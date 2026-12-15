namespace Rbt.WebRtc.Rtp

open System
open System.Collections.Generic
open Rbt.WebRtc
open Rbt.WebRtc.Congestion

type MediaPacerConfig = {
    TwccExtId: int option
    NackHistorySize: int
    PacingFactor: float
    InitialBurstBytes: float
    MaxBurstBytes: float
    StartBitrateBps: float
    MinBitrateBps: float
    MaxBitrateBps: float
}

module MediaPacerConfig =
    let defaultConfig = {
        TwccExtId = Some (int RtpExtensionId.TransportCc)
        NackHistorySize = 2048
        PacingFactor = 1.25
        InitialBurstBytes = 2400.0
        MaxBurstBytes = 16000.0
        StartBitrateBps = 2_500_000.0
        MinBitrateBps = 50_000.0
        MaxBitrateBps = 8_000_000.0
    }

type PacedPacket = {
    Packet: RtpPacket
    TwccSeq: uint16 option
    IsRetransmit: bool
    SendTimeMs: float
}

type private PacerStreamState = {
    mutable NextSeq: uint16
    mutable NextTimestamp: uint32
    HistoryPackets: RtpPacket option array
    HistorySeqs: int array
}

/// Outbound RTP media pacer providing per-SSRC sequence/timestamp stamping,
/// NACK retransmission ring buffer, transport-wide CC (TWCC) extension stamping,
/// and a GCC-driven token-bucket pacing budget.
type MediaPacer(?config: MediaPacerConfig, ?gccEstimator: GccEstimator) =
    let cfg = defaultArg config MediaPacerConfig.defaultConfig
    let historySize = max 16 cfg.NackHistorySize
    let gcc = defaultArg gccEstimator (GccEstimator(cfg.StartBitrateBps))
    let sync = obj()

    let streams = Dictionary<uint32, PacerStreamState>()
    let retransmitQueue = Queue<RtpPacket>()
    let mediaQueue = Queue<RtpPacket>()

    // TWCC history ring buffer
    let twccRingSize = 2048
    let twccHistory : (uint16 * float * int) array = Array.zeroCreate twccRingSize
    let mutable nextTwccSeq = 0us

    // Pacing token bucket
    let mutable targetBitrateBps = max cfg.MinBitrateBps (min cfg.MaxBitrateBps gcc.Bitrate)
    let mutable budgetBytes = cfg.InitialBurstBytes
    let mutable lastDrainMs : float option = None
    let mutable totalBytesSent = 0UL
    let mutable totalPacketsSent = 0UL
    let mutable totalRetransmitsSent = 0UL

    let getOrCreateStream (ssrc: Ssrc) =
        match streams.TryGetValue(ssrc.Value) with
        | true, st -> st
        | false, _ ->
            let st = {
                NextSeq = 0us
                NextTimestamp = 0u
                HistoryPackets = Array.zeroCreate historySize
                HistorySeqs = Array.create historySize -1
            }
            streams.[ssrc.Value] <- st
            st

    let recordForNack (pkt: RtpPacket) =
        let st = getOrCreateStream pkt.Header.Ssrc
        let seq = pkt.Header.SequenceNumber
        let idx = int seq % historySize
        st.HistoryPackets.[idx] <- Some pkt
        st.HistorySeqs.[idx] <- int seq

    let stampTwccIfEnabled (pkt: RtpPacket) (nowMs: float) : RtpPacket * uint16 option =
        match cfg.TwccExtId with
        | None -> pkt, None
        | Some twId ->
            let twSeq = nextTwccSeq
            nextTwccSeq <- nextTwccSeq + 1us
            let seqBytes = [| byte (twSeq >>> 8); byte twSeq |]
            let rawCopy = pkt.RawData.ToArray()
            let updatedPkt =
                if RtpPacket.tryOverwriteOneByteExtension (rawCopy.AsSpan()) twId (ReadOnlySpan(seqBytes)) then
                    match RtpPacket.parse (ReadOnlyMemory(rawCopy)) with
                    | Ok p -> p
                    | Error _ -> pkt
                else
                    // Rebuild packet with the 1-byte TWCC extension header added
                    let extData = [| byte ((twId <<< 4) ||| 0x01); seqBytes.[0]; seqBytes.[1]; 0uy |]
                    let newHdr = {
                        pkt.Header with
                            Extension = true
                            ExtensionProfile = Some 0xBEDEus
                            ExtensionData = Some extData
                    }
                    let hdrBuf = Array.zeroCreate<byte> 64
                    let hdrLen = RtpHeader.serialize newHdr (hdrBuf.AsSpan())
                    let payload = pkt.Payload.ToArray()
                    let full = Array.zeroCreate<byte> (hdrLen + payload.Length)
                    Array.blit hdrBuf 0 full 0 hdrLen
                    Array.blit payload 0 full hdrLen payload.Length
                    {
                        Header = newHdr
                        Payload = ReadOnlyMemory(full, hdrLen, payload.Length)
                        RawData = ReadOnlyMemory(full)
                    }
            twccHistory.[int twSeq &&& (twccRingSize - 1)] <- (twSeq, nowMs, updatedPkt.RawData.Length)
            updatedPkt, Some twSeq

    member _.Gcc = gcc
    member _.TargetBitrateBps = targetBitrateBps
    member _.AvailableBudgetBytes = budgetBytes
    member _.NextTwccSeq = nextTwccSeq
    member _.QueueCount = retransmitQueue.Count + mediaQueue.Count
    member _.RetransmitQueueCount = retransmitQueue.Count
    member _.MediaQueueCount = mediaQueue.Count
    member _.TotalBytesSent = totalBytesSent
    member _.TotalPacketsSent = totalPacketsSent
    member _.TotalRetransmitsSent = totalRetransmitsSent

    /// Initialize or reset a stream's starting sequence number and RTP timestamp.
    member _.ConfigureStream(ssrc: Ssrc, initialSeq: uint16, initialTimestamp: uint32) =
        lock sync (fun () ->
            let st = getOrCreateStream ssrc
            st.NextSeq <- initialSeq
            st.NextTimestamp <- initialTimestamp
        )

    /// Stamp a new outbound RTP packet for `ssrc`, advancing its sequence number
    /// and (optionally) timestamp.
    member _.StampNew
        (
            ssrc: Ssrc,
            payloadType: PayloadType,
            marker: bool,
            payload: byte array,
            ?timestamp: uint32,
            ?timestampIncrement: uint32
        ) : RtpPacket =
        lock sync (fun () ->
            let st = getOrCreateStream ssrc
            let seq = st.NextSeq
            st.NextSeq <- seq + 1us
            let ts =
                match timestamp with
                | Some t ->
                    st.NextTimestamp <- t
                    t
                | None ->
                    let t = st.NextTimestamp
                    st.NextTimestamp <- t + defaultArg timestampIncrement 0u
                    t
            RtpPacket.create payloadType ssrc seq ts marker cfg.TwccExtId payload
        )

    /// Rewrite an existing `RtpPacket` with the stream's next sequence number
    /// (and optional timestamp) and return the stamped packet.
    member _.StampExisting(ssrc: Ssrc, packet: RtpPacket, ?timestamp: uint32) : RtpPacket =
        lock sync (fun () ->
            let st = getOrCreateStream ssrc
            let seq = st.NextSeq
            st.NextSeq <- seq + 1us
            let ts =
                match timestamp with
                | Some t ->
                    st.NextTimestamp <- t
                    t
                | None -> packet.Header.Timestamp
            let buf = Array.zeroCreate<byte> packet.RawData.Length
            let len = RtpPacket.rewriteHeader ssrc seq ts packet (buf.AsMemory())
            match RtpPacket.parse (ReadOnlyMemory(buf, 0, len)) with
            | Ok p -> p
            | Error _ -> packet
        )

    /// Enqueue a packet for paced transmission.
    member _.Enqueue(packet: RtpPacket, ?isRetransmit: bool) =
        lock sync (fun () ->
            if defaultArg isRetransmit false then
                retransmitQueue.Enqueue(packet)
            else
                mediaQueue.Enqueue(packet)
        )

    /// Stamp a payload and enqueue it directly for paced transmission.
    member this.EnqueuePayload
        (
            ssrc: Ssrc,
            payloadType: PayloadType,
            marker: bool,
            payload: byte array,
            ?timestamp: uint32,
            ?timestampIncrement: uint32
        ) : RtpPacket =
        let pkt = this.StampNew(ssrc, payloadType, marker, payload, ?timestamp = timestamp, ?timestampIncrement = timestampIncrement)
        this.Enqueue(pkt, false)
        pkt

    /// Look up packets requested by an RTCP NACK in the per-SSRC retransmission ring buffer.
    member _.LookupNackPackets(nack: NackPacket) : RtpPacket list =
        lock sync (fun () ->
            match streams.TryGetValue(nack.MediaSsrc.Value) with
            | false, _ -> []
            | true, st ->
                [
                    for seq in RtcpParser.expandNackItems nack.Items do
                        let idx = int seq % historySize
                        if st.HistorySeqs.[idx] = int seq then
                            match st.HistoryPackets.[idx] with
                            | Some pkt -> yield pkt
                            | None -> ()
                ]
        )

    /// Process an inbound RTCP NACK by queueing matching packets from the
    /// retransmission ring buffer at high priority. Returns the count queued.
    member this.OnNack(nack: NackPacket) : int =
        let pkts = this.LookupNackPackets(nack)
        lock sync (fun () ->
            for p in pkts do
                retransmitQueue.Enqueue(p)
        )
        pkts.Length

    /// Feed an inbound TWCC feedback packet to GCC and update the pacing target bitrate.
    member _.OnTwccFeedback(fb: TwccFeedback) : float =
        lock sync (fun () ->
            let acked =
                fb.Arrivals
                |> List.choose (fun (twSeq, arrTicks) ->
                    let s, sendMs, sz = twccHistory.[int twSeq &&& (twccRingSize - 1)]
                    if s = twSeq && sz > 0 then
                        Some { SendMs = sendMs; ArrivalMs = float arrTicks / 4.0; SizeBytes = sz }
                    else
                        None)
            if not (List.isEmpty acked) then
                let est = gcc.OnAcked acked
                targetBitrateBps <- max cfg.MinBitrateBps (min cfg.MaxBitrateBps est)
            targetBitrateBps
        )

    /// Feed a fractional loss observation `[0.0 .. 1.0]` to GCC and update target bitrate.
    member _.OnLossFeedback(fractionLost: float) : float =
        lock sync (fun () ->
            let est = gcc.OnLoss fractionLost
            targetBitrateBps <- max cfg.MinBitrateBps (min cfg.MaxBitrateBps est)
            targetBitrateBps
        )

    /// Feed an RTCP ReceptionReport's `FractionLost` to GCC and update target bitrate.
    member this.OnReceiverReport(rr: ReceptionReport) : float =
        this.OnLossFeedback(float rr.FractionLost / 256.0)

    /// Advance the pacing clock to `nowMs`, refill the byte budget from the
    /// GCC-driven target bitrate, and emit packets ready to transmit (retransmissions first).
    member _.Drain(nowMs: float) : PacedPacket list =
        lock sync (fun () ->
            match lastDrainMs with
            | None ->
                lastDrainMs <- Some nowMs
            | Some prev ->
                let dtMs = max 0.0 (nowMs - prev)
                let pacedBps = targetBitrateBps * cfg.PacingFactor
                let added = (dtMs / 1000.0) * (pacedBps / 8.0)
                budgetBytes <- min cfg.MaxBurstBytes (budgetBytes + added)
                lastDrainMs <- Some nowMs

            let emitted = ResizeArray<PacedPacket>()
            let mutable canSend = true

            while canSend do
                let nextOpt =
                    if retransmitQueue.Count > 0 then Some (retransmitQueue.Peek(), true)
                    elif mediaQueue.Count > 0 then Some (mediaQueue.Peek(), false)
                    else None

                match nextOpt with
                | None ->
                    canSend <- false
                | Some (pkt, isRetrans) ->
                    let required = min cfg.MaxBurstBytes (float pkt.RawData.Length)
                    if budgetBytes >= required then
                        if isRetrans then retransmitQueue.Dequeue() |> ignore
                        else mediaQueue.Dequeue() |> ignore

                        let stamped, twSeq = stampTwccIfEnabled pkt nowMs
                        if not isRetrans then
                            recordForNack stamped
                        else
                            totalRetransmitsSent <- totalRetransmitsSent + 1UL

                        budgetBytes <- budgetBytes - float stamped.RawData.Length
                        totalBytesSent <- totalBytesSent + uint64 stamped.RawData.Length
                        totalPacketsSent <- totalPacketsSent + 1UL
                        emitted.Add({
                            Packet = stamped
                            TwccSeq = twSeq
                            IsRetransmit = isRetrans
                            SendTimeMs = nowMs
                        })
                    else
                        canSend <- false

            List.ofSeq emitted
        )
