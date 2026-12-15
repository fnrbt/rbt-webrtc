namespace Rbt.WebRtc.Rtp

open System
open System.Collections.Generic
open Rbt.WebRtc

/// Helpers for converting between wall-clock time and RFC 3550 / 5905 64-bit NTP timestamps.
module NtpTime =
    let [<Literal>] private NtpEpochUnixOffsetSeconds = 2208988800UL

    /// Convert a DateTimeOffset to 64-bit NTP `(msw, lsw)`.
    let fromDateTimeOffset (dt: DateTimeOffset) : uint32 * uint32 =
        let unixTicks = dt.UtcTicks - DateTimeOffset.UnixEpoch.Ticks
        let wholeSec = unixTicks / TimeSpan.TicksPerSecond
        let remTicks = unixTicks % TimeSpan.TicksPerSecond
        let adjSec, adjTicks =
            if remTicks < 0L then wholeSec - 1L, remTicks + TimeSpan.TicksPerSecond
            else wholeSec, remTicks
        let msw = uint32 (uint64 adjSec + NtpEpochUnixOffsetSeconds)
        let lsw = uint32 ((uint64 adjTicks <<< 32) / uint64 TimeSpan.TicksPerSecond)
        msw, lsw

    /// Convert 64-bit NTP `(msw, lsw)` to seconds since NTP epoch.
    let toSeconds (msw: uint32) (lsw: uint32) : float =
        float msw + float lsw / 4294967296.0

    /// Convert seconds since NTP epoch to `(msw, lsw)`.
    let fromSeconds (ntpSeconds: float) : uint32 * uint32 =
        let whole = floor ntpSeconds
        let frac = ntpSeconds - whole
        uint32 whole, uint32 (frac * 4294967296.0)

    /// Extract the compact 32-bit LSR representation (middle 32 bits of 64-bit NTP).
    let toCompact32 (msw: uint32) (lsw: uint32) : uint32 =
        ((msw &&& 0xFFFFu) <<< 16) ||| (lsw >>> 16)

/// W3C `RTCInboundRtpStreamStats`-compatible snapshot record.
type InboundRtpStats = {
    Id: string
    TimestampMs: float
    Ssrc: uint32
    Kind: MediaKind
    PacketsReceived: uint64
    BytesReceived: uint64
    PacketsLost: int64
    JitterSeconds: float
    ExtendedHighestSequenceNumber: uint32
    FractionLost: float
    NackCount: uint64
    PliCount: uint64
    FirCount: uint64
    FramesDecoded: uint64
    KeyFramesDecoded: uint64
    RoundTripTimeMs: float option
}

/// W3C `RTCOutboundRtpStreamStats`-compatible snapshot record.
type OutboundRtpStats = {
    Id: string
    TimestampMs: float
    Ssrc: uint32
    Kind: MediaKind
    PacketsSent: uint64
    BytesSent: uint64
    RetransmittedPacketsSent: uint64
    RetransmittedBytesSent: uint64
    NackCount: uint64
    PliCount: uint64
    FirCount: uint64
    FramesEncoded: uint64
    KeyFramesEncoded: uint64
    TargetBitrateBps: float option
    RoundTripTimeMs: float option
}

/// W3C `RTCIceCandidatePairStats`-compatible snapshot record.
type CandidatePairStats = {
    Id: string
    TimestampMs: float
    LocalCandidate: string
    RemoteCandidate: string
    State: string
    Nominated: bool
    BytesSent: uint64
    BytesReceived: uint64
    PacketsSent: uint64
    PacketsReceived: uint64
    CurrentRoundTripTimeMs: float option
    AvailableOutgoingBitrateBps: float option
}

/// W3C `RTCDataChannelStats`-compatible snapshot record.
type DataChannelStats = {
    Id: string
    TimestampMs: float
    Label: string
    DataChannelIdentifier: int
    State: string
    MessagesSent: uint64
    BytesSent: uint64
    MessagesReceived: uint64
    BytesReceived: uint64
}

/// Aggregated W3C `RTCStatsReport` snapshot.
type RtcStatsSnapshot = {
    TimestampMs: float
    InboundRtp: InboundRtpStats list
    OutboundRtp: OutboundRtpStats list
    CandidatePairs: CandidatePairStats list
    DataChannels: DataChannelStats list
}

type private FeedbackInboundState = {
    Ssrc: Ssrc
    mutable Kind: MediaKind
    mutable ClockRate: int
    mutable Initialized: bool
    mutable BaseSeq: uint16
    mutable MaxSeq: uint16
    mutable Cycles: uint32
    mutable PacketsReceived: uint64
    mutable BytesReceived: uint64
    mutable ExpectedPrior: uint32
    mutable ReceivedPrior: uint64
    mutable LastFractionLost: byte
    mutable LastArrivalMs: float
    mutable LastRtpTimestamp: uint32
    mutable JitterUnits: float
    mutable LastSrNtpMsw: uint32 option
    mutable LastSrNtpLsw: uint32 option
    mutable LastSrRtpTimestamp: uint32 option
    mutable LastSrReceivedMs: float option
    mutable NackCount: uint64
    mutable PliCount: uint64
    mutable FirCount: uint64
    mutable FramesDecoded: uint64
    mutable KeyFramesDecoded: uint64
    mutable RoundTripTimeMs: float option
}

type private FeedbackOutboundState = {
    Ssrc: Ssrc
    mutable Kind: MediaKind
    mutable ClockRate: int
    mutable PacketsSent: uint64
    mutable BytesSent: uint64
    mutable RetransmittedPacketsSent: uint64
    mutable RetransmittedBytesSent: uint64
    mutable LastRtpTimestamp: uint32
    mutable NackCount: uint64
    mutable PliCount: uint64
    mutable FirCount: uint64
    mutable FramesEncoded: uint64
    mutable KeyFramesEncoded: uint64
    mutable TargetBitrateBps: float option
    mutable RoundTripTimeMs: float option
}

/// Tracks per-SSRC inbound/outbound RTP statistics (RFC 3550 jitter, loss,
/// extended sequence numbers, SR NTP<->RTP lip-sync mappings), generates RTCP
/// SR/RR/NACK/PLI/FIR/TWCC packets, and produces W3C `RtcStatsSnapshot` values.
type RtcpFeedbackEngine() =
    let sync = obj()
    let inbound = Dictionary<uint32, FeedbackInboundState>()
    let outbound = Dictionary<uint32, FeedbackOutboundState>()
    let candidatePairs = Dictionary<string, CandidatePairStats>()
    let dataChannels = Dictionary<string, DataChannelStats>()
    let firSeqNrs = Dictionary<uint32, byte>()

    // TWCC receiver-side arrival history
    let mutable twccInitialized = false
    let mutable twccHighestExtSeq = 0L
    let mutable twccFbCount = 0uy
    let twccArrivals = SortedDictionary<int64, uint16 * int64>()

    let defaultKindAndClock (pt: PayloadType) =
        match Codec.fromPayloadType (int pt.Value) with
        | Codec.Opus -> Audio, 48000
        | Codec.VP8 | Codec.VP9 | Codec.H264 -> Video, 90000
        | Codec.Unknown _ -> Video, 90000

    let getOrCreateInbound (ssrc: Ssrc) (kind: MediaKind) (clockRate: int) =
        match inbound.TryGetValue(ssrc.Value) with
        | true, st -> st
        | false, _ ->
            let st = {
                Ssrc = ssrc
                Kind = kind
                ClockRate = max 1 clockRate
                Initialized = false
                BaseSeq = 0us
                MaxSeq = 0us
                Cycles = 0u
                PacketsReceived = 0UL
                BytesReceived = 0UL
                ExpectedPrior = 0u
                ReceivedPrior = 0UL
                LastFractionLost = 0uy
                LastArrivalMs = 0.0
                LastRtpTimestamp = 0u
                JitterUnits = 0.0
                LastSrNtpMsw = None
                LastSrNtpLsw = None
                LastSrRtpTimestamp = None
                LastSrReceivedMs = None
                NackCount = 0UL
                PliCount = 0UL
                FirCount = 0UL
                FramesDecoded = 0UL
                KeyFramesDecoded = 0UL
                RoundTripTimeMs = None
            }
            inbound.[ssrc.Value] <- st
            st

    let getOrCreateOutbound (ssrc: Ssrc) (kind: MediaKind) (clockRate: int) =
        match outbound.TryGetValue(ssrc.Value) with
        | true, st -> st
        | false, _ ->
            let st = {
                Ssrc = ssrc
                Kind = kind
                ClockRate = max 1 clockRate
                PacketsSent = 0UL
                BytesSent = 0UL
                RetransmittedPacketsSent = 0UL
                RetransmittedBytesSent = 0UL
                LastRtpTimestamp = 0u
                NackCount = 0UL
                PliCount = 0UL
                FirCount = 0UL
                FramesEncoded = 0UL
                KeyFramesEncoded = 0UL
                TargetBitrateBps = None
                RoundTripTimeMs = None
            }
            outbound.[ssrc.Value] <- st
            st

    let buildReceptionReport (st: FeedbackInboundState) (nowMs: float) : ReceptionReport option =
        if not st.Initialized then None
        else
            let extHighest = st.Cycles ||| uint32 st.MaxSeq
            let expected = extHighest - uint32 st.BaseSeq + 1u
            let cumLost = int expected - int st.PacketsReceived
            let expectedInterval = expected - st.ExpectedPrior
            let receivedInterval = uint32 (st.PacketsReceived - st.ReceivedPrior)
            let lostInterval = int expectedInterval - int receivedInterval
            let fraction =
                if expectedInterval = 0u || lostInterval <= 0 then 0uy
                else byte (min 255 ((lostInterval * 256) / int expectedInterval))

            st.ExpectedPrior <- expected
            st.ReceivedPrior <- st.PacketsReceived
            st.LastFractionLost <- fraction

            let lastSr =
                match st.LastSrNtpMsw, st.LastSrNtpLsw with
                | Some msw, Some lsw -> NtpTime.toCompact32 msw lsw
                | _ -> 0u

            let dlsr =
                match st.LastSrReceivedMs with
                | Some srTime -> uint32 (max 0.0 ((nowMs - srTime) * 65.536))
                | None -> 0u

            Some {
                Ssrc = st.Ssrc
                FractionLost = fraction
                CumulativeLost = max -8388608 (min 8388607 cumLost)
                ExtHighestSeq = extHighest
                Jitter = uint32 (max 0.0 st.JitterUnits)
                LastSr = lastSr
                DelaySinceLastSr = dlsr
            }

    /// Record an inbound RTP packet for RFC 3550 sequence, jitter, and loss tracking.
    member _.OnInboundRtp(packet: RtpPacket, arrivalMs: float, ?kind: MediaKind, ?clockRate: int) =
        lock sync (fun () ->
            let defKind, defClock = defaultKindAndClock packet.Header.PayloadType
            let k = defaultArg kind defKind
            let cr = defaultArg clockRate defClock
            let st = getOrCreateInbound packet.Header.Ssrc k cr
            st.Kind <- k
            st.ClockRate <- max 1 cr

            let seq = packet.Header.SequenceNumber
            let ts = packet.Header.Timestamp
            if not st.Initialized then
                st.Initialized <- true
                st.BaseSeq <- seq
                st.MaxSeq <- seq
                st.Cycles <- 0u
                st.LastArrivalMs <- arrivalMs
                st.LastRtpTimestamp <- ts
            else
                let udelta = seq - st.MaxSeq
                if udelta < 32768us then
                    if seq < st.MaxSeq then
                        st.Cycles <- st.Cycles + 0x10000u
                    st.MaxSeq <- seq

                let arrClock = arrivalMs * float st.ClockRate / 1000.0
                let prevClock = st.LastArrivalMs * float st.ClockRate / 1000.0
                let tsDiff = float (int32 (ts - st.LastRtpTimestamp))
                let d = abs ((arrClock - prevClock) - tsDiff)
                st.JitterUnits <- st.JitterUnits + (d - st.JitterUnits) / 16.0
                st.LastArrivalMs <- arrivalMs
                st.LastRtpTimestamp <- ts

            st.PacketsReceived <- st.PacketsReceived + 1UL
            st.BytesReceived <- st.BytesReceived + uint64 packet.Payload.Length
        )

    /// Record a decoded video/audio frame on an inbound SSRC.
    member _.OnInboundFrameDecoded(ssrc: Ssrc, isKeyframe: bool) =
        lock sync (fun () ->
            match inbound.TryGetValue(ssrc.Value) with
            | true, st ->
                st.FramesDecoded <- st.FramesDecoded + 1UL
                if isKeyframe then st.KeyFramesDecoded <- st.KeyFramesDecoded + 1UL
            | false, _ -> ()
        )

    /// Record an outbound RTP packet (or retransmission) for SR and stats generation.
    member _.OnOutboundRtp
        (
            ssrc: Ssrc,
            rtpTimestamp: uint32,
            payloadBytes: int,
            ?kind: MediaKind,
            ?clockRate: int,
            ?isRetransmit: bool,
            ?targetBitrateBps: float
        ) =
        lock sync (fun () ->
            let k = defaultArg kind Video
            let cr = defaultArg clockRate (if k = Audio then 48000 else 90000)
            let st = getOrCreateOutbound ssrc k cr
            st.Kind <- k
            st.ClockRate <- max 1 cr
            st.PacketsSent <- st.PacketsSent + 1UL
            st.BytesSent <- st.BytesSent + uint64 (max 0 payloadBytes)
            st.LastRtpTimestamp <- rtpTimestamp
            if defaultArg isRetransmit false then
                st.RetransmittedPacketsSent <- st.RetransmittedPacketsSent + 1UL
                st.RetransmittedBytesSent <- st.RetransmittedBytesSent + uint64 (max 0 payloadBytes)
            match targetBitrateBps with
            | Some b -> st.TargetBitrateBps <- Some b
            | None -> ()
        )

    /// Record an encoded frame on an outbound SSRC.
    member _.OnOutboundFrameEncoded(ssrc: Ssrc, isKeyframe: bool) =
        lock sync (fun () ->
            match outbound.TryGetValue(ssrc.Value) with
            | true, st ->
                st.FramesEncoded <- st.FramesEncoded + 1UL
                if isKeyframe then st.KeyFramesEncoded <- st.KeyFramesEncoded + 1UL
            | false, _ -> ()
        )

    /// Process an inbound RTCP Sender Report: records NTP<->RTP mapping for
    /// A/V lip-sync and LSR/DLSR calculation.
    member _.OnInboundSr(sr: SenderReportPacket, arrivalMs: float, ?kind: MediaKind, ?clockRate: int) =
        lock sync (fun () ->
            let k = defaultArg kind Video
            let cr = defaultArg clockRate (if k = Audio then 48000 else 90000)
            let st = getOrCreateInbound sr.Ssrc k cr
            st.LastSrNtpMsw <- Some sr.SenderInfo.NtpTimestampMsw
            st.LastSrNtpLsw <- Some sr.SenderInfo.NtpTimestampLsw
            st.LastSrRtpTimestamp <- Some sr.SenderInfo.RtpTimestamp
            st.LastSrReceivedMs <- Some arrivalMs
        )

    /// Process inbound Reception Reports (from RR or SR) to compute RTT (ms)
    /// for matching outbound SSRCs.
    member _.OnInboundReceptionReports(reports: ReceptionReport list, nowNtp: DateTimeOffset) =
        lock sync (fun () ->
            let msw, lsw = NtpTime.fromDateTimeOffset nowNtp
            let nowCompact = NtpTime.toCompact32 msw lsw
            for rr in reports do
                if rr.LastSr <> 0u then
                    let elapsedCompact = uint32 (nowCompact - rr.LastSr)
                    let rttUnits = int64 elapsedCompact - int64 rr.DelaySinceLastSr
                    if rttUnits >= 0L then
                        let rttMs = float rttUnits / 65.536
                        match outbound.TryGetValue(rr.Ssrc.Value) with
                        | true, st -> st.RoundTripTimeMs <- Some rttMs
                        | false, _ -> ()
        )

    /// Process an inbound RTCP packet (SR, RR, NACK, PLI, FIR) to update stats.
    member this.ProcessInboundRtcp(packet: RtcpPacket, arrivalMs: float, ?nowNtp: DateTimeOffset) =
        let ntp = defaultArg nowNtp DateTimeOffset.UtcNow
        match packet with
        | SR sr ->
            this.OnInboundSr(sr, arrivalMs)
            this.OnInboundReceptionReports(sr.ReceptionReports, ntp)
        | RR rr ->
            this.OnInboundReceptionReports(rr.ReceptionReports, ntp)
        | Nack nack ->
            lock sync (fun () ->
                match outbound.TryGetValue(nack.MediaSsrc.Value) with
                | true, st -> st.NackCount <- st.NackCount + 1UL
                | false, _ -> ())
        | Pli pli ->
            lock sync (fun () ->
                match outbound.TryGetValue(pli.MediaSsrc.Value) with
                | true, st -> st.PliCount <- st.PliCount + 1UL
                | false, _ -> ())
        | Fir fir ->
            lock sync (fun () ->
                for item in fir.Items do
                    match outbound.TryGetValue(item.Ssrc.Value) with
                    | true, st -> st.FirCount <- st.FirCount + 1UL
                    | false, _ -> ())
        | _ -> ()

    /// Convert an RTP timestamp from `ssrc` to NTP seconds using the latest received SR.
    member _.RtpToNtpSeconds(ssrc: Ssrc, rtpTimestamp: uint32) : float option =
        lock sync (fun () ->
            match inbound.TryGetValue(ssrc.Value) with
            | true, st ->
                match st.LastSrNtpMsw, st.LastSrNtpLsw, st.LastSrRtpTimestamp with
                | Some msw, Some lsw, Some srRtp ->
                    let srNtp = NtpTime.toSeconds msw lsw
                    let diffSec = float (int32 (rtpTimestamp - srRtp)) / float st.ClockRate
                    Some (srNtp + diffSec)
                | _ -> None
            | false, _ -> None
        )

    /// Convert NTP seconds to an RTP timestamp for `ssrc` using its latest SR mapping.
    member _.NtpSecondsToRtp(ssrc: Ssrc, ntpSeconds: float) : uint32 option =
        lock sync (fun () ->
            match inbound.TryGetValue(ssrc.Value) with
            | true, st ->
                match st.LastSrNtpMsw, st.LastSrNtpLsw, st.LastSrRtpTimestamp with
                | Some msw, Some lsw, Some srRtp ->
                    let srNtp = NtpTime.toSeconds msw lsw
                    let diffTicks = int64 (round ((ntpSeconds - srNtp) * float st.ClockRate))
                    Some (srRtp + uint32 diffTicks)
                | _ -> None
            | false, _ -> None
        )

    /// Compute the A/V lip-sync offset in milliseconds:
    /// `(audioNtp - videoNtp) * 1000.0` (positive = audio ahead of video).
    member this.CalculateLipSyncOffsetMs
        (
            audioSsrc: Ssrc,
            audioRtpTimestamp: uint32,
            videoSsrc: Ssrc,
            videoRtpTimestamp: uint32
        ) : float option =
        match this.RtpToNtpSeconds(audioSsrc, audioRtpTimestamp),
              this.RtpToNtpSeconds(videoSsrc, videoRtpTimestamp) with
        | Some aSec, Some vSec -> Some ((aSec - vSec) * 1000.0)
        | _ -> None

    /// Compute the A/V lip-sync offset (ms) using each SSRC's latest received RTP timestamp.
    member this.CalculateLatestLipSyncOffsetMs(audioSsrc: Ssrc, videoSsrc: Ssrc) : float option =
        let tsOpt =
            lock sync (fun () ->
                match inbound.TryGetValue(audioSsrc.Value), inbound.TryGetValue(videoSsrc.Value) with
                | (true, a), (true, v) when a.Initialized && v.Initialized ->
                    Some (a.LastRtpTimestamp, v.LastRtpTimestamp)
                | _ -> None)
        match tsOpt with
        | Some (aTs, vTs) -> this.CalculateLipSyncOffsetMs(audioSsrc, aTs, videoSsrc, vTs)
        | None -> None

    /// Record a received packet's transport-wide sequence number and arrival time
    /// (ms) for receiver-side TWCC feedback generation.
    member _.RecordTwccArrival(twccSeq: uint16, arrivalMs: float) =
        lock sync (fun () ->
            let ticks = int64 (round (arrivalMs * 4.0))
            if not twccInitialized then
                twccInitialized <- true
                twccHighestExtSeq <- int64 twccSeq
                twccArrivals.[int64 twccSeq] <- (twccSeq, ticks)
            else
                let delta = int64 (int16 (twccSeq - uint16 twccHighestExtSeq))
                let ext = twccHighestExtSeq + delta
                if ext > twccHighestExtSeq then
                    twccHighestExtSeq <- ext
                twccArrivals.[ext] <- (twccSeq, ticks)
        )

    /// Generate a TWCC feedback packet covering all recorded arrivals since the
    /// previous feedback report, or None if no arrivals are pending.
    member _.CreateTwccFeedback() : TwccFeedback option =
        lock sync (fun () ->
            if twccArrivals.Count = 0 then None
            else
                let items = [ for kv in twccArrivals -> kv.Key, kv.Value ]
                let minExt = fst items.Head
                let maxExt = fst (List.last items)
                let baseSeq = snd items.Head |> fst
                let minTicks = items |> List.map (snd >> snd) |> List.min
                let refUnits = int64 (floor (float minTicks / 256.0))
                let refTicks = refUnits * 256L
                let statusCount = int (maxExt - minExt + 1L)
                let arrivals = [ for (_, (s, t)) in items -> (s, t) ]
                let fbCount = twccFbCount
                twccFbCount <- twccFbCount + 1uy
                twccArrivals.Clear()
                Some {
                    BaseSeq = baseSeq
                    ReferenceTicks = refTicks
                    FeedbackPacketCount = fbCount
                    Arrivals = arrivals
                    StatusCount = statusCount
                }
        )

    /// Generate an RTCP Receiver Report covering all tracked inbound SSRCs.
    member _.CreateReceiverReport(senderSsrc: Ssrc, nowMs: float) : ReceiverReportPacket =
        lock sync (fun () ->
            let reports =
                inbound.Values
                |> Seq.choose (fun st -> buildReceptionReport st nowMs)
                |> Seq.toList
            { Ssrc = senderSsrc; ReceptionReports = reports }
        )

    /// Generate an RTCP Sender Report for an outbound `ssrc`.
    member _.CreateSenderReport(ssrc: Ssrc, now: DateTimeOffset, nowMs: float, ?includeReceptionReports: bool) : SenderReportPacket =
        lock sync (fun () ->
            let msw, lsw = NtpTime.fromDateTimeOffset now
            let pktCount, octCount, rtpTs =
                match outbound.TryGetValue(ssrc.Value) with
                | true, st -> uint32 st.PacketsSent, uint32 st.BytesSent, st.LastRtpTimestamp
                | false, _ -> 0u, 0u, 0u
            let reports =
                if defaultArg includeReceptionReports true then
                    inbound.Values
                    |> Seq.choose (fun st -> buildReceptionReport st nowMs)
                    |> Seq.toList
                else []
            {
                Ssrc = ssrc
                SenderInfo = {
                    NtpTimestampMsw = msw
                    NtpTimestampLsw = lsw
                    RtpTimestamp = rtpTs
                    SenderPacketCount = pktCount
                    SenderOctetCount = octCount
                }
                ReceptionReports = reports
            }
        )

    /// Generate an RTCP Generic NACK packet for missing sequence numbers.
    member _.CreateNack(senderSsrc: Ssrc, mediaSsrc: Ssrc, seqNums: uint16 list) : NackPacket =
        lock sync (fun () ->
            match inbound.TryGetValue(mediaSsrc.Value) with
            | true, st -> st.NackCount <- st.NackCount + 1UL
            | false, _ -> ()
            match RtcpFeedback.createNack senderSsrc mediaSsrc seqNums with
            | Nack n -> n
            | _ -> { SenderSsrc = senderSsrc; MediaSsrc = mediaSsrc; Items = [] }
        )

    /// Generate an RTCP PLI packet for `mediaSsrc`.
    member _.CreatePli(senderSsrc: Ssrc, mediaSsrc: Ssrc) : PliPacket =
        lock sync (fun () ->
            match inbound.TryGetValue(mediaSsrc.Value) with
            | true, st -> st.PliCount <- st.PliCount + 1UL
            | false, _ -> ()
            { SenderSsrc = senderSsrc; MediaSsrc = mediaSsrc }
        )

    /// Generate an RTCP FIR packet for `mediaSsrc`, advancing its 8-bit FIR seqNr.
    member _.CreateFir(senderSsrc: Ssrc, mediaSsrc: Ssrc) : FirPacket =
        lock sync (fun () ->
            match inbound.TryGetValue(mediaSsrc.Value) with
            | true, st -> st.FirCount <- st.FirCount + 1UL
            | false, _ -> ()
            let nextSeq =
                match firSeqNrs.TryGetValue(mediaSsrc.Value) with
                | true, s -> s + 1uy
                | false, _ -> 1uy
            firSeqNrs.[mediaSsrc.Value] <- nextSeq
            { SenderSsrc = senderSsrc; Items = [ { Ssrc = mediaSsrc; SeqNr = nextSeq } ] }
        )

    /// Serialize an RTCP packet list (or single packet) into a fresh byte array.
    member _.SerializePackets(senderSsrc: Ssrc, mediaSsrc: Ssrc, packets: RtcpPacket list) : byte array =
        let buf = Array.zeroCreate<byte> 4096
        let mutable off = 0
        for p in packets do
            match p with
            | SR sr -> off <- off + RtcpPacket.serializeSenderReport sr (buf.AsSpan(off))
            | RR rr -> off <- off + RtcpPacket.serializeReceiverReport rr (buf.AsSpan(off))
            | Nack n -> off <- off + RtcpPacket.serializeNack n (buf.AsSpan(off))
            | Pli pli -> off <- off + RtcpPacket.serializePli pli (buf.AsSpan(off))
            | Fir fir -> off <- off + RtcpPacket.serializeFir fir (buf.AsSpan(off))
            | Remb remb -> off <- off + RtcpPacket.serializeRemb remb (buf.AsSpan(off))
            | Twcc fb -> off <- off + RtcpPacket.serializeTwcc senderSsrc mediaSsrc fb (buf.AsSpan(off))
            | RtcpPacket.Unknown raw ->
                Array.blit raw 0 buf off raw.Length
                off <- off + raw.Length
        if off = 0 then [||] else buf.[..off - 1]

    /// Upsert ICE candidate pair stats for `GetStats`.
    member _.UpdateCandidatePairStats(stats: CandidatePairStats) =
        lock sync (fun () -> candidatePairs.[stats.Id] <- stats)

    /// Upsert SCTP data channel stats for `GetStats`.
    member _.UpdateDataChannelStats(stats: DataChannelStats) =
        lock sync (fun () -> dataChannels.[stats.Id] <- stats)

    /// Produce a W3C `getStats()`-compatible `RtcStatsSnapshot` at `nowMs`.
    member _.GetStats(nowMs: float) : RtcStatsSnapshot =
        lock sync (fun () ->
            let inStats = [
                for st in inbound.Values do
                    let extHighest = if st.Initialized then st.Cycles ||| uint32 st.MaxSeq else 0u
                    let expected = if st.Initialized then int64 extHighest - int64 st.BaseSeq + 1L else 0L
                    let lost = max 0L (expected - int64 st.PacketsReceived)
                    yield {
                        Id = $"inbound-rtp-{st.Ssrc.Value}"
                        TimestampMs = nowMs
                        Ssrc = st.Ssrc.Value
                        Kind = st.Kind
                        PacketsReceived = st.PacketsReceived
                        BytesReceived = st.BytesReceived
                        PacketsLost = lost
                        JitterSeconds = st.JitterUnits / float (max 1 st.ClockRate)
                        ExtendedHighestSequenceNumber = extHighest
                        FractionLost = float st.LastFractionLost / 256.0
                        NackCount = st.NackCount
                        PliCount = st.PliCount
                        FirCount = st.FirCount
                        FramesDecoded = st.FramesDecoded
                        KeyFramesDecoded = st.KeyFramesDecoded
                        RoundTripTimeMs = st.RoundTripTimeMs
                    }
            ]
            let outStats = [
                for st in outbound.Values do
                    yield {
                        Id = $"outbound-rtp-{st.Ssrc.Value}"
                        TimestampMs = nowMs
                        Ssrc = st.Ssrc.Value
                        Kind = st.Kind
                        PacketsSent = st.PacketsSent
                        BytesSent = st.BytesSent
                        RetransmittedPacketsSent = st.RetransmittedPacketsSent
                        RetransmittedBytesSent = st.RetransmittedBytesSent
                        NackCount = st.NackCount
                        PliCount = st.PliCount
                        FirCount = st.FirCount
                        FramesEncoded = st.FramesEncoded
                        KeyFramesEncoded = st.KeyFramesEncoded
                        TargetBitrateBps = st.TargetBitrateBps
                        RoundTripTimeMs = st.RoundTripTimeMs
                    }
            ]
            {
                TimestampMs = nowMs
                InboundRtp = inStats
                OutboundRtp = outStats
                CandidatePairs = List.ofSeq candidatePairs.Values
                DataChannels = List.ofSeq dataChannels.Values
            }
        )
