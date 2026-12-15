namespace Rbt.WebRtc.Rtp

open System
open System.Collections.Generic
open Rbt.WebRtc

[<RequireQualifiedAccess>]
type JitterBufferMode =
    | Video
    | Audio

type JitterBufferConfig = {
    Mode: JitterBufferMode
    ClockRate: int
    Codec: Codec option
    MaxBufferDepth: int
    MinDelayMs: float
    MaxDelayMs: float
    InitialDelayMs: float
    NackEnabled: bool
    NackInitialDelayMs: float
    NackBackoffMs: float
    NackMaxAttempts: int
    MaxWaitForMissingMs: float
    PacketIntervalMs: float
}

module JitterBufferConfig =
    let defaultVideo = {
        Mode = JitterBufferMode.Video
        ClockRate = 90000
        Codec = None
        MaxBufferDepth = 512
        MinDelayMs = 10.0
        MaxDelayMs = 250.0
        InitialDelayMs = 20.0
        NackEnabled = true
        NackInitialDelayMs = 0.0
        NackBackoffMs = 20.0
        NackMaxAttempts = 5
        MaxWaitForMissingMs = 150.0
        PacketIntervalMs = 33.33
    }

    let defaultAudio = {
        Mode = JitterBufferMode.Audio
        ClockRate = 48000
        Codec = Some Codec.Opus
        MaxBufferDepth = 256
        MinDelayMs = 20.0
        MaxDelayMs = 200.0
        InitialDelayMs = 20.0
        NackEnabled = true
        NackInitialDelayMs = 0.0
        NackBackoffMs = 20.0
        NackMaxAttempts = 3
        MaxWaitForMissingMs = 60.0
        PacketIntervalMs = 20.0
    }

type VideoFrameReady = {
    Packets: RtpPacket list
    Timestamp: uint32
    IsKeyframe: bool
}

type JitterOutput =
    | PacketReady of RtpPacket
    | FrameReady of VideoFrameReady
    | PacketLost of seq: uint16 * timestamp: uint32
    | NeedsPli of reason: string

type private BufferedPacket = {
    Packet: RtpPacket
    ExtSeq: int64
    ArrivalMs: float
}

type private MissingEntry = {
    ExtSeq: int64
    Seq: uint16
    FirstDetectedMs: float
    mutable LastNackMs: float option
    mutable Attempts: int
}

/// Receive-side RTP jitter buffer supporting 16-bit wraparound-safe ordering,
/// adaptive jitter delay, NACK gap tracking with per-sequence backoff and
/// attempt cap, video frame assembly with keyframe-loss/PLI signaling, and
/// scheduled audio playout with PLC loss signaling.
type JitterBuffer(config: JitterBufferConfig) =
    let packets = SortedDictionary<int64, BufferedPacket>()
    let missing = Dictionary<int64, MissingEntry>()

    let mutable initialized = false
    let mutable highestExtSeq = 0L
    let mutable nextPlayoutExtSeq = 0L

    // Adaptive RFC 3550 interarrival jitter tracking (in ms)
    let mutable prevArrivalMs = 0.0
    let mutable prevRtpTs = 0u
    let mutable jitterMs = 0.0
    let mutable targetDelayMs = config.InitialDelayMs

    // Audio playout schedule
    let mutable nextPlayoutTimeMs = 0.0
    let mutable lastEmittedTs = 0u
    let mutable packetIntervalMs = config.PacketIntervalMs

    // Video keyframe / PLI tracking
    let mutable awaitingKeyframe = true
    let mutable keyframeLossCount = 0
    let mutable pliCount = 0
    let mutable packetsReceived = 0UL
    let mutable packetsLost = 0UL
    let mutable nacksGenerated = 0UL

    let isPacketKeyframe (pkt: RtpPacket) : bool =
        if pkt.Payload.Length = 0 then false
        else
            let span = pkt.Payload.Span
            let codec =
                match config.Codec with
                | Some c -> c
                | None -> Codec.fromPayloadType (int pkt.Header.PayloadType.Value)
            match codec with
            | Codec.H264 ->
                let naluType = span.[0] &&& 0x1Fuy
                if naluType = 5uy || naluType = 7uy then true
                elif naluType = 24uy then
                    // STAP-A: inspect contained NAL units
                    let mutable off = 1
                    let mutable found = false
                    while off + 2 <= span.Length && not found do
                        let sz = (int span.[off] <<< 8) ||| int span.[off + 1]
                        off <- off + 2
                        if sz > 0 && off + sz <= span.Length then
                            let t = span.[off] &&& 0x1Fuy
                            if t = 5uy || t = 7uy then found <- true
                            off <- off + sz
                        else
                            off <- span.Length
                    found
                elif naluType = 28uy && span.Length >= 2 then
                    let sBit = (span.[1] &&& 0x80uy) <> 0uy
                    let innerType = span.[1] &&& 0x1Fuy
                    sBit && (innerType = 5uy || innerType = 7uy)
                else false
            | Codec.VP8 ->
                let descLen = Vp8Depacketizer.ParseDescriptor(span)
                if descLen < span.Length then
                    let sBit = (span.[0] &&& 0x10uy) <> 0uy
                    sBit && (span.[descLen] &&& 0x01uy) = 0uy
                else false
            | Codec.VP9 ->
                (span.[0] &&& 0x40uy) = 0uy
            | _ -> false

    let isContinuationFragment (pkt: RtpPacket) : bool =
        if pkt.Payload.Length = 0 then false
        else
            let span = pkt.Payload.Span
            let codec =
                match config.Codec with
                | Some c -> c
                | None -> Codec.fromPayloadType (int pkt.Header.PayloadType.Value)
            match codec with
            | Codec.H264 ->
                let naluType = span.[0] &&& 0x1Fuy
                naluType = 28uy && span.Length >= 2 && (span.[1] &&& 0x80uy) = 0uy
            | Codec.VP8 ->
                (span.[0] &&& 0x10uy) = 0uy
            | _ -> false

    let updateJitter (arrivalMs: float) (rtpTs: uint32) =
        let tsDiffMs =
            float (int32 (rtpTs - prevRtpTs)) * 1000.0 / float (max 1 config.ClockRate)
        let arrivalDiffMs = arrivalMs - prevArrivalMs
        let d = abs (arrivalDiffMs - tsDiffMs)
        jitterMs <- jitterMs + (d - jitterMs) / 16.0
        let rawTarget = max config.MinDelayMs (2.5 * jitterMs + config.MinDelayMs * 0.5)
        targetDelayMs <- max config.MinDelayMs (min config.MaxDelayMs rawTarget)
        prevArrivalMs <- arrivalMs
        prevRtpTs <- rtpTs

    let evictOverflow () =
        while packets.Count > config.MaxBufferDepth do
            match packets |> Seq.tryHead with
            | Some kv ->
                let oldestKey = kv.Key
                packets.Remove(oldestKey) |> ignore
                missing.Remove(oldestKey) |> ignore
                if oldestKey >= nextPlayoutExtSeq then
                    nextPlayoutExtSeq <- oldestKey + 1L
                    let staleMissing = [ for m in missing do if m.Key < nextPlayoutExtSeq then yield m.Key ]
                    for k in staleMissing do
                        missing.Remove(k) |> ignore
            | None -> ()

    member _.Mode = config.Mode
    member _.JitterMs = jitterMs
    member _.TargetDelayMs = targetDelayMs
    member _.BufferedCount = packets.Count
    member _.PendingGapCount = missing.Count
    member _.PacketsReceived = packetsReceived
    member _.PacketsLost = packetsLost
    member _.NacksGenerated = nacksGenerated
    member _.KeyframeLossCount = keyframeLossCount
    member _.PliCount = pliCount
    member _.AwaitingKeyframe = awaitingKeyframe
    member _.ExtendedHighestSeq = if initialized then Some highestExtSeq else None
    member _.NextPlayoutExtSeq = if initialized then Some nextPlayoutExtSeq else None

    /// Push a received RTP packet into the jitter buffer at arrival time `nowMs`.
    member _.Push(packet: RtpPacket, nowMs: float) =
        let seq = packet.Header.SequenceNumber
        if not initialized then
            initialized <- true
            let ext = int64 seq
            highestExtSeq <- ext
            nextPlayoutExtSeq <- ext
            prevArrivalMs <- nowMs
            prevRtpTs <- packet.Header.Timestamp
            lastEmittedTs <- packet.Header.Timestamp
            nextPlayoutTimeMs <- nowMs + targetDelayMs
            packets.[ext] <- { Packet = packet; ExtSeq = ext; ArrivalMs = nowMs }
            packetsReceived <- packetsReceived + 1UL
        else
            let delta = int64 (int16 (seq - uint16 highestExtSeq))
            let extSeq = highestExtSeq + delta

            // Update audio packet interval estimate when consecutive packet arrives
            if config.Mode = JitterBufferMode.Audio && delta = 1L then
                let tsDeltaMs = float (int32 (packet.Header.Timestamp - prevRtpTs)) * 1000.0 / float (max 1 config.ClockRate)
                if tsDeltaMs > 0.0 && tsDeltaMs <= 120.0 then
                    packetIntervalMs <- tsDeltaMs

            updateJitter nowMs packet.Header.Timestamp

            if extSeq < nextPlayoutExtSeq || packets.ContainsKey(extSeq) then
                // Too late or duplicate packet — drop
                ()
            else
                if extSeq > highestExtSeq + 1L then
                    for gap in highestExtSeq + 1L .. extSeq - 1L do
                        if not (missing.ContainsKey(gap)) then
                            missing.[gap] <- {
                                ExtSeq = gap
                                Seq = uint16 gap
                                FirstDetectedMs = nowMs
                                LastNackMs = None
                                Attempts = 0
                            }
                if extSeq > highestExtSeq then
                    highestExtSeq <- extSeq

                missing.Remove(extSeq) |> ignore
                packets.[extSeq] <- { Packet = packet; ExtSeq = extSeq; ArrivalMs = nowMs }
                packetsReceived <- packetsReceived + 1UL
                evictOverflow ()

    /// Collect sequence numbers that currently require a NACK retransmission
    /// request, respecting per-sequence backoff and `NackMaxAttempts`.
    member _.GetPendingNacks(nowMs: float) : uint16 list =
        if not config.NackEnabled || missing.Count = 0 then []
        else
            let toNack = ResizeArray<int64 * uint16>()
            for kv in missing do
                let entry = kv.Value
                if entry.ExtSeq >= nextPlayoutExtSeq && entry.Attempts < config.NackMaxAttempts then
                    let due =
                        match entry.LastNackMs with
                        | None ->
                            nowMs - entry.FirstDetectedMs >= config.NackInitialDelayMs
                        | Some lastMs ->
                            let backoff = config.NackBackoffMs * float (1 <<< min 4 (entry.Attempts - 1))
                            nowMs - lastMs >= backoff
                    if due then
                        entry.LastNackMs <- Some nowMs
                        entry.Attempts <- entry.Attempts + 1
                        toNack.Add((entry.ExtSeq, entry.Seq))
            if toNack.Count = 0 then []
            else
                toNack.Sort(fun (a, _) (b, _) -> compare a b)
                nacksGenerated <- nacksGenerated + uint64 toNack.Count
                [ for (_, s) in toNack -> s ]

    member private _.PollVideo(nowMs: float) : JitterOutput list =
        let outputs = ResizeArray<JitterOutput>()
        let mutable keepGoing = true

        while keepGoing && initialized && nextPlayoutExtSeq <= highestExtSeq do
            match packets.TryGetValue(nextPlayoutExtSeq) with
            | false, _ ->
                // Gap right at nextPlayoutExtSeq
                match missing.TryGetValue(nextPlayoutExtSeq) with
                | true, gap when nowMs - gap.FirstDetectedMs >= config.MaxWaitForMissingMs ->
                    // Gap expired unrecovered: check if next buffered packet belongs to a keyframe or continuation
                    missing.Remove(nextPlayoutExtSeq) |> ignore
                    packetsLost <- packetsLost + 1UL
                    let mutable cur = nextPlayoutExtSeq + 1L
                    while cur <= highestExtSeq && not (packets.ContainsKey(cur)) do
                        if missing.Remove(cur) then
                            packetsLost <- packetsLost + 1UL
                        cur <- cur + 1L

                    let mutable droppedKf = awaitingKeyframe
                    if cur <= highestExtSeq then
                        match packets.TryGetValue(cur) with
                        | true, firstAfter ->
                            if isPacketKeyframe firstAfter.Packet then
                                droppedKf <- true
                            if isContinuationFragment firstAfter.Packet then
                                let brokenTs = firstAfter.Packet.Header.Timestamp
                                while cur <= highestExtSeq do
                                    match packets.TryGetValue(cur) with
                                    | true, bp when bp.Packet.Header.Timestamp = brokenTs ->
                                        if isPacketKeyframe bp.Packet then droppedKf <- true
                                        packets.Remove(cur) |> ignore
                                        cur <- cur + 1L
                                    | false, _ when missing.ContainsKey(cur) ->
                                        missing.Remove(cur) |> ignore
                                        packetsLost <- packetsLost + 1UL
                                        cur <- cur + 1L
                                    | _ ->
                                        cur <- highestExtSeq + 1L // break inner loop
                                // Re-find actual next key/cur
                                let mutable scan = nextPlayoutExtSeq + 1L
                                while scan <= highestExtSeq && not (packets.ContainsKey(scan)) && not (missing.ContainsKey(scan)) do
                                    scan <- scan + 1L
                                nextPlayoutExtSeq <- scan
                            else
                                nextPlayoutExtSeq <- cur
                        | false, _ ->
                            nextPlayoutExtSeq <- cur
                    else
                        nextPlayoutExtSeq <- cur

                    if droppedKf then
                        keyframeLossCount <- keyframeLossCount + 1
                    awaitingKeyframe <- true
                    pliCount <- pliCount + 1
                    outputs.Add(NeedsPli (if droppedKf then "Keyframe packet lost" else "Video packet gap expired"))
                | _ ->
                    keepGoing <- false

            | true, startPkt ->
                let frameTs = startPkt.Packet.Header.Timestamp
                let firstArrival = startPkt.ArrivalMs
                let framePkts = ResizeArray<BufferedPacket>()
                let mutable scan = nextPlayoutExtSeq
                let mutable complete = false
                let mutable hitGap = None

                while not complete && Option.isNone hitGap && scan <= highestExtSeq do
                    match packets.TryGetValue(scan) with
                    | true, bp ->
                        if bp.Packet.Header.Timestamp = frameTs then
                            framePkts.Add(bp)
                            if bp.Packet.Header.Marker then
                                complete <- true
                            scan <- scan + 1L
                        else
                            // Timestamp changed cleanly without gap -> previous frame is complete
                            complete <- true
                    | false, _ ->
                        hitGap <- Some scan

                if complete then
                    if nowMs - firstArrival >= targetDelayMs then
                        let pkts = [ for bp in framePkts -> bp.Packet ]
                        for bp in framePkts do
                            packets.Remove(bp.ExtSeq) |> ignore
                            missing.Remove(bp.ExtSeq) |> ignore
                        nextPlayoutExtSeq <- nextPlayoutExtSeq + int64 framePkts.Count
                        let isKf = pkts |> List.exists isPacketKeyframe
                        if isKf then awaitingKeyframe <- false
                        lastEmittedTs <- frameTs
                        outputs.Add(FrameReady { Packets = pkts; Timestamp = frameTs; IsKeyframe = isKf })
                    else
                        keepGoing <- false
                else
                    match hitGap with
                    | Some gapSeq ->
                        match missing.TryGetValue(gapSeq) with
                        | true, gap when nowMs - gap.FirstDetectedMs >= config.MaxWaitForMissingMs ->
                            // Gap inside an incomplete frame expired unrecovered: drop the whole broken frame
                            let mutable isKf = awaitingKeyframe || (framePkts |> Seq.exists (fun bp -> isPacketKeyframe bp.Packet))
                            for bp in framePkts do
                                packets.Remove(bp.ExtSeq) |> ignore
                            missing.Remove(gapSeq) |> ignore
                            packetsLost <- packetsLost + 1UL
                            let mutable after = gapSeq + 1L
                            let mutable doneSkipping = false
                            while after <= highestExtSeq && not doneSkipping do
                                match packets.TryGetValue(after) with
                                | true, bp when bp.Packet.Header.Timestamp = frameTs ->
                                    if isPacketKeyframe bp.Packet then isKf <- true
                                    packets.Remove(after) |> ignore
                                    after <- after + 1L
                                | false, _ when missing.ContainsKey(after) ->
                                    missing.Remove(after) |> ignore
                                    packetsLost <- packetsLost + 1UL
                                    after <- after + 1L
                                | _ ->
                                    doneSkipping <- true
                            nextPlayoutExtSeq <- after
                            if isKf then
                                keyframeLossCount <- keyframeLossCount + 1
                            awaitingKeyframe <- true
                            pliCount <- pliCount + 1
                            outputs.Add(NeedsPli (if isKf then "Keyframe fragment lost" else "Frame fragment gap expired"))
                        | _ ->
                            keepGoing <- false
                    | None ->
                        // End of currently received packets, waiting for marker packet
                        keepGoing <- false

        List.ofSeq outputs

    member private _.PollAudio(nowMs: float) : JitterOutput list =
        let outputs = ResizeArray<JitterOutput>()
        let mutable keepGoing = true

        while keepGoing && initialized && nextPlayoutExtSeq <= highestExtSeq && nowMs >= nextPlayoutTimeMs do
            match packets.TryGetValue(nextPlayoutExtSeq) with
            | true, bp ->
                packets.Remove(nextPlayoutExtSeq) |> ignore
                missing.Remove(nextPlayoutExtSeq) |> ignore
                lastEmittedTs <- bp.Packet.Header.Timestamp
                nextPlayoutExtSeq <- nextPlayoutExtSeq + 1L
                nextPlayoutTimeMs <- nextPlayoutTimeMs + packetIntervalMs
                outputs.Add(PacketReady bp.Packet)
            | false, _ ->
                let expired =
                    match missing.TryGetValue(nextPlayoutExtSeq) with
                    | true, gap ->
                        not config.NackEnabled || (nowMs - gap.FirstDetectedMs >= config.MaxWaitForMissingMs)
                    | false, _ ->
                        true

                if expired then
                    let seq16 = uint16 nextPlayoutExtSeq
                    let samplesPerPkt = uint32 (round (packetIntervalMs * float config.ClockRate / 1000.0))
                    let estTs = lastEmittedTs + samplesPerPkt
                    lastEmittedTs <- estTs
                    missing.Remove(nextPlayoutExtSeq) |> ignore
                    packetsLost <- packetsLost + 1UL
                    nextPlayoutExtSeq <- nextPlayoutExtSeq + 1L
                    nextPlayoutTimeMs <- nextPlayoutTimeMs + packetIntervalMs
                    outputs.Add(PacketLost (seq16, estTs))
                else
                    keepGoing <- false

        List.ofSeq outputs

    /// Drain ready frames (Video mode) or scheduled packets / PLC loss signals
    /// (Audio mode) as of `nowMs`.
    member this.Poll(nowMs: float) : JitterOutput list =
        match config.Mode with
        | JitterBufferMode.Video -> this.PollVideo(nowMs)
        | JitterBufferMode.Audio -> this.PollAudio(nowMs)

    /// Reset all jitter buffer state.
    member _.Reset() =
        packets.Clear()
        missing.Clear()
        initialized <- false
        highestExtSeq <- 0L
        nextPlayoutExtSeq <- 0L
        prevArrivalMs <- 0.0
        prevRtpTs <- 0u
        jitterMs <- 0.0
        targetDelayMs <- config.InitialDelayMs
        nextPlayoutTimeMs <- 0.0
        lastEmittedTs <- 0u
        packetIntervalMs <- config.PacketIntervalMs
        awaitingKeyframe <- true
        keyframeLossCount <- 0
        pliCount <- 0
        packetsReceived <- 0UL
        packetsLost <- 0UL
        nacksGenerated <- 0UL
