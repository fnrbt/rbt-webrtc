module Rbt.WebRtc.Tests.JitterAndRtcpTests

open System
open Xunit
open Rbt.WebRtc
open Rbt.WebRtc.Rtp
open Rbt.WebRtc.Congestion

let private makeVideoPacket (ssrc: uint32) (pt: byte) (seq: uint16) (ts: uint32) (marker: bool) (payload: byte array) =
    RtpPacket.create (PayloadType.Create pt) (Ssrc.Create ssrc) seq ts marker None payload

let private makeAudioPacket (ssrc: uint32) (seq: uint16) (ts: uint32) (payload: byte array) =
    RtpPacket.create (PayloadType.Create 111uy) (Ssrc.Create ssrc) seq ts false None payload

[<Fact>]
let ``JitterBuffer reorders out-of-order packets and handles 16-bit sequence wraparound`` () =
    let cfg = { JitterBufferConfig.defaultVideo with InitialDelayMs = 0.0; MinDelayMs = 0.0; Codec = Some Codec.H264 }
    let jb = JitterBuffer(cfg)

    let idr = Array.init 2500 (fun i -> if i = 0 then 0x65uy else byte (i &&& 0xFF))
    let annexB = Array.concat [ [| 0uy; 0uy; 0uy; 1uy |]; idr ]
    let packetizer = H264Packetizer(mtu = 900, payloadType = PayloadType.Create 100uy, ssrc = Ssrc.Create 0x100u, initialSeq = 65534us)
    let pkts = packetizer.Packetize(annexB, 90000u)
    // 2500 bytes at 900B MTU => 3 FU-A fragments: seqs 65534, 65535, 0
    Assert.Equal(3, pkts.Length)
    Assert.Equal(65534us, pkts.[0].Header.SequenceNumber)
    Assert.Equal(65535us, pkts.[1].Header.SequenceNumber)
    Assert.Equal(0us, pkts.[2].Header.SequenceNumber)

    // Also create a second frame spanning 1 -> 2
    let pframe = Array.init 1200 (fun i -> if i = 0 then 0x41uy else byte ((i * 3) &&& 0xFF))
    let pAnnexB = Array.concat [ [| 0uy; 0uy; 0uy; 1uy |]; pframe ]
    let pkts2 = packetizer.Packetize(pAnnexB, 93000u)
    Assert.Equal(2, pkts2.Length)
    Assert.Equal(1us, pkts2.[0].Header.SequenceNumber)
    Assert.Equal(2us, pkts2.[1].Header.SequenceNumber)

    // Deliver out-of-order across wraparound: 65534, 0, 65535, then 2, 1
    jb.Push(pkts.[0], 0.0)
    jb.Push(pkts.[2], 2.0)
    Assert.Empty(jb.Poll(2.0)) // still missing 65535
    jb.Push(pkts.[1], 5.0)

    jb.Push(pkts2.[1], 30.0)
    jb.Push(pkts2.[0], 32.0)

    let ready = jb.Poll(35.0)
    Assert.Equal(2, ready.Length)

    match ready.[0], ready.[1] with
    | FrameReady f1, FrameReady f2 ->
        Assert.True(f1.IsKeyframe)
        Assert.False(f2.IsKeyframe)
        Assert.Equal<uint16 list>([ 65534us; 65535us; 0us ], f1.Packets |> List.map (fun p -> p.Header.SequenceNumber))
        Assert.Equal<uint16 list>([ 1us; 2us ], f2.Packets |> List.map (fun p -> p.Header.SequenceNumber))

        let depkt = H264Depacketizer()
        let mutable out1 = None
        for p in f1.Packets do
            out1 <- depkt.HandlePacket(p.Payload.ToArray(), p.Header.SequenceNumber, p.Header.Timestamp, p.Header.Marker)
        Assert.True(out1.IsSome)
        Assert.Equal<byte array>(idr, (H264Packetizer.splitNals out1.Value).[0])

        let mutable out2 = None
        for p in f2.Packets do
            out2 <- depkt.HandlePacket(p.Payload.ToArray(), p.Header.SequenceNumber, p.Header.Timestamp, p.Header.Marker)
        Assert.True(out2.IsSome)
        Assert.Equal<byte array>(pframe, (H264Packetizer.splitNals out2.Value).[0])
    | other ->
        Assert.Fail($"Expected two FrameReady outputs, got {other}")

[<Fact>]
let ``JitterBuffer NACK generation with backoff, cap, and recovery`` () =
    let cfg = {
        JitterBufferConfig.defaultVideo with
            InitialDelayMs = 0.0
            MinDelayMs = 0.0
            NackInitialDelayMs = 0.0
            NackBackoffMs = 20.0
            NackMaxAttempts = 3
            MaxWaitForMissingMs = 200.0
    }
    let jb = JitterBuffer(cfg)

    let p10 = makeVideoPacket 1u 100uy 10us 9000u false [| 0x65uy; 1uy |]
    let p11 = makeVideoPacket 1u 100uy 11us 9000u false [| 0x65uy; 2uy |]
    let p12 = makeVideoPacket 1u 100uy 12us 9000u true [| 0x65uy; 3uy |]

    jb.Push(p10, 0.0)
    jb.Push(p12, 10.0) // gap 11 detected at t=10

    // Attempt 1 immediate at t=10
    Assert.Equal<uint16 list>([ 11us ], jb.GetPendingNacks(10.0))
    // Too early at t=20 (< 20ms backoff)
    Assert.Empty(jb.GetPendingNacks(20.0))
    // Attempt 2 at t=30 (10 + 20)
    Assert.Equal<uint16 list>([ 11us ], jb.GetPendingNacks(30.0))
    // Backoff doubles to 40ms -> too early at t=50
    Assert.Empty(jb.GetPendingNacks(50.0))
    // Attempt 3 at t=70 (30 + 40)
    Assert.Equal<uint16 list>([ 11us ], jb.GetPendingNacks(70.0))
    // Max attempts (3) reached -> no more NACKs even later
    Assert.Empty(jb.GetPendingNacks(200.0))

    // Retransmitted packet arrives at t=80 -> frame completes
    jb.Push(p11, 80.0)
    let ready = jb.Poll(80.0)
    Assert.Single(ready) |> ignore
    match ready.[0] with
    | FrameReady f -> Assert.Equal(3, f.Packets.Length)
    | other -> Assert.Fail($"Expected FrameReady, got {other}")

[<Fact>]
let ``JitterBuffer unrecoverable video keyframe loss signals NeedsPli`` () =
    let cfg = {
        JitterBufferConfig.defaultVideo with
            Codec = Some Codec.H264
            InitialDelayMs = 0.0
            MinDelayMs = 0.0
            MaxWaitForMissingMs = 100.0
    }
    let jb = JitterBuffer(cfg)

    // Keyframe FU-A split across seq 1, 2 (lost), 3 (marker)
    let fuaStart = [| 0x7Cuy; 0x85uy; 0xAAuy |] // NRI=3, type=28, S=1, nalType=5 (IDR)
    let fuaEnd = [| 0x7Cuy; 0x45uy; 0xBBuy |]
    let p1 = makeVideoPacket 1u 100uy 1us 9000u false fuaStart
    let p3 = makeVideoPacket 1u 100uy 3us 9000u true fuaEnd
    let p4 = makeVideoPacket 1u 100uy 4us 12000u true [| 0x41uy; 0xCCuy |]

    jb.Push(p1, 0.0)
    jb.Push(p3, 5.0)
    jb.Push(p4, 35.0)

    Assert.Empty(jb.Poll(50.0)) // still waiting for seq 2

    // At t=110, seq 2 (detected at t=5) expires (>= 100ms)
    let outputs = jb.Poll(110.0)
    Assert.Equal(2, outputs.Length)
    match outputs.[0], outputs.[1] with
    | NeedsPli _, FrameReady fNext ->
        Assert.True(jb.KeyframeLossCount >= 1)
        Assert.Equal(12000u, fNext.Timestamp)
    | other ->
        Assert.Fail($"Expected NeedsPli then FrameReady, got {other}")

[<Fact>]
let ``JitterBuffer audio mode schedules playout and signals PacketLost for Opus PLC`` () =
    let cfg = {
        JitterBufferConfig.defaultAudio with
            InitialDelayMs = 20.0
            MinDelayMs = 20.0
            PacketIntervalMs = 20.0
            MaxWaitForMissingMs = 40.0
    }
    let jb = JitterBuffer(cfg)

    let a0 = makeAudioPacket 2u 100us 48000u [| 0x08uy; 1uy |]
    let a2 = makeAudioPacket 2u 102us 49920u [| 0x08uy; 3uy |]

    jb.Push(a0, 0.0)
    jb.Push(a2, 40.0) // gap 101 detected at t=40

    // At t=10 (< 20ms initial delay): nothing ready
    Assert.Empty(jb.Poll(10.0))

    // At t=20: packet 100 plays out
    let out1 = jb.Poll(20.0)
    Assert.Single(out1) |> ignore
    match out1.[0] with
    | PacketReady p -> Assert.Equal(100us, p.Header.SequenceNumber)
    | other -> Assert.Fail($"Expected PacketReady(100), got {other}")

    // At t=40: packet 101 is due, still within MaxWaitForMissingMs (40ms from detection at t=40)
    Assert.Empty(jb.Poll(40.0))

    // At t=85: gap 101 expired (85 - 40 >= 40) -> PacketLost(101) followed by PacketReady(102)
    let out2 = jb.Poll(85.0)
    Assert.Equal(2, out2.Length)
    match out2.[0], out2.[1] with
    | PacketLost (seq, _), PacketReady p ->
        Assert.Equal(101us, seq)
        Assert.Equal(102us, p.Header.SequenceNumber)
    | other ->
        Assert.Fail($"Expected PacketLost(101) then PacketReady(102), got {other}")

[<Fact>]
let ``RTCP RR, SR, FIR, and TWCC serialization and parsing roundtrips`` () =
    let senderSsrc = Ssrc.Create 0x11223344u
    let mediaSsrc = Ssrc.Create 0x55667788u
    let rrReport : ReceptionReport = {
        Ssrc = mediaSsrc
        FractionLost = 12uy
        CumulativeLost = 42
        ExtHighestSeq = 0x00010005u
        Jitter = 128u
        LastSr = 0xABCD1234u
        DelaySinceLastSr = 6554u
    }

    let sr : SenderReportPacket = {
        Ssrc = mediaSsrc
        SenderInfo = {
            NtpTimestampMsw = 0xE0001234u
            NtpTimestampLsw = 0x80000000u
            RtpTimestamp = 900000u
            SenderPacketCount = 500u
            SenderOctetCount = 450000u
        }
        ReceptionReports = [ rrReport ]
    }

    let rr : ReceiverReportPacket = {
        Ssrc = senderSsrc
        ReceptionReports = [ rrReport ]
    }

    let fir : FirPacket = {
        SenderSsrc = senderSsrc
        Items = [ { Ssrc = mediaSsrc; SeqNr = 7uy } ]
    }

    let refTicks = 256L * 50L
    let twcc : TwccFeedback = {
        BaseSeq = 65534us
        ReferenceTicks = refTicks
        FeedbackPacketCount = 3uy
        Arrivals = [ (65534us, refTicks + 4L); (65535us, refTicks + 12L); (1us, refTicks + 300L) ]
        StatusCount = 4
    }

    let engine = RtcpFeedbackEngine()
    let bytes =
        engine.SerializePackets(
            senderSsrc,
            mediaSsrc,
            [ SR sr; RR rr; Fir fir; Twcc twcc ]
        )

    match RtcpParser.parse (ReadOnlyMemory(bytes)) with
    | Error e -> Assert.Fail($"RtcpParser.parse failed: {e}")
    | Ok compound ->
        let srs = RtcpParser.getSenderReports compound
        let rrs = RtcpParser.getReceiverReports compound
        let firs = RtcpParser.getFirs compound
        let twccs = RtcpParser.getTwccs compound

        Assert.Single(srs) |> ignore
        Assert.Equal(sr.Ssrc, srs.[0].Ssrc)
        Assert.Equal(sr.SenderInfo, srs.[0].SenderInfo)
        Assert.Equal(rrReport, srs.[0].ReceptionReports.[0])

        Assert.Single(rrs) |> ignore
        Assert.Equal(rr.Ssrc, rrs.[0].Ssrc)
        Assert.Equal(rrReport, rrs.[0].ReceptionReports.[0])

        Assert.Single(firs) |> ignore
        Assert.Equal(fir.SenderSsrc, firs.[0].SenderSsrc)
        Assert.Equal<FirItem list>(fir.Items, firs.[0].Items)

        Assert.Single(twccs) |> ignore
        Assert.Equal(twcc.BaseSeq, twccs.[0].BaseSeq)
        Assert.Equal(twcc.StatusCount, twccs.[0].StatusCount)
        Assert.Equal(twcc.ReferenceTicks, twccs.[0].ReferenceTicks)
        Assert.Equal(twcc.FeedbackPacketCount, twccs.[0].FeedbackPacketCount)
        Assert.Equal<(uint16 * int64) list>(twcc.Arrivals, twccs.[0].Arrivals)

[<Fact>]
let ``RtcpFeedbackEngine tracks inbound stats, lip-sync NTP-RTP offset, and W3C getStats`` () =
    let engine = RtcpFeedbackEngine()
    let audioSsrc = Ssrc.Create 0xA0000001u
    let videoSsrc = Ssrc.Create 0xB0000002u
    let localSsrc = Ssrc.Create 0xC0000003u

    // Feed inbound audio packets across 16-bit wraparound with 1 lost packet (65535 lost)
    engine.OnInboundRtp(makeAudioPacket audioSsrc.Value 65534us 48000u (Array.zeroCreate 80), 0.0, MediaKind.Audio, 48000)
    engine.OnInboundRtp(makeAudioPacket audioSsrc.Value 0us 49920u (Array.zeroCreate 80), 40.0, MediaKind.Audio, 48000)
    engine.OnInboundRtp(makeAudioPacket audioSsrc.Value 1us 50880u (Array.zeroCreate 80), 65.0, MediaKind.Audio, 48000)

    // Feed inbound video packet
    engine.OnInboundRtp(makeVideoPacket videoSsrc.Value 100uy 10us 90000u true (Array.zeroCreate 500), 50.0, MediaKind.Video, 90000)

    // Feed SRs mapping both streams to the same NTP wall-clock instant (t_ntp = 1000.0s)
    // Audio SR: NTP=1000.0s <-> RTP=48000
    // Video SR: NTP=1000.0s <-> RTP=90000
    let msw, lsw = NtpTime.fromSeconds 1000.0
    engine.OnInboundSr({
        Ssrc = audioSsrc
        SenderInfo = { NtpTimestampMsw = msw; NtpTimestampLsw = lsw; RtpTimestamp = 48000u; SenderPacketCount = 1u; SenderOctetCount = 80u }
        ReceptionReports = []
    }, 10.0, MediaKind.Audio, 48000)
    engine.OnInboundSr({
        Ssrc = videoSsrc
        SenderInfo = { NtpTimestampMsw = msw; NtpTimestampLsw = lsw; RtpTimestamp = 90000u; SenderPacketCount = 1u; SenderOctetCount = 500u }
        ReceptionReports = []
    }, 10.0, MediaKind.Video, 90000)

    // Audio RTP=50400 (+50ms from 48000 at 48kHz), Video RTP=91800 (+20ms from 90000 at 90kHz) -> offset = +30.0 ms
    let offsetMs = engine.CalculateLipSyncOffsetMs(audioSsrc, 50400u, videoSsrc, 91800u)
    Assert.True(offsetMs.IsSome)
    Assert.InRange(offsetMs.Value, 29.9, 30.1)

    // Latest lip-sync: audio last ts=50880 (+60ms), video last ts=90000 (+0ms) -> +60ms
    let latestOffset = engine.CalculateLatestLipSyncOffsetMs(audioSsrc, videoSsrc)
    Assert.True(latestOffset.IsSome)
    Assert.InRange(latestOffset.Value, 59.9, 60.1)

    // RR generation verifies extended highest seq + cumulative lost
    let rr = engine.CreateReceiverReport(localSsrc, 100.0)
    let audioRr = rr.ReceptionReports |> List.find (fun r -> r.Ssrc = audioSsrc)
    Assert.Equal(0x00010001u, audioRr.ExtHighestSeq)
    Assert.Equal(1, audioRr.CumulativeLost)
    Assert.True(audioRr.FractionLost > 0uy)

    // Record candidate pair & data channel stats, then check GetStats snapshot
    engine.UpdateCandidatePairStats({
        Id = "cp-1"
        TimestampMs = 100.0
        LocalCandidate = "192.168.1.10:5000"
        RemoteCandidate = "203.0.113.5:6000"
        State = "succeeded"
        Nominated = true
        BytesSent = 1024UL
        BytesReceived = 2048UL
        PacketsSent = 10UL
        PacketsReceived = 20UL
        CurrentRoundTripTimeMs = Some 12.5
        AvailableOutgoingBitrateBps = Some 2_500_000.0
    })
    engine.UpdateDataChannelStats({
        Id = "dc-0"
        TimestampMs = 100.0
        Label = "input"
        DataChannelIdentifier = 0
        State = "open"
        MessagesSent = 5UL
        BytesSent = 250UL
        MessagesReceived = 8UL
        BytesReceived = 400UL
    })

    let snap = engine.GetStats(100.0)
    Assert.Equal(2, snap.InboundRtp.Length)
    Assert.Single(snap.CandidatePairs) |> ignore
    Assert.Single(snap.DataChannels) |> ignore
    let audioStats = snap.InboundRtp |> List.find (fun s -> s.Ssrc = audioSsrc.Value)
    Assert.Equal(3UL, audioStats.PacketsReceived)
    Assert.Equal(1L, audioStats.PacketsLost)
    Assert.Equal(0x00010001u, audioStats.ExtendedHighestSequenceNumber)

[<Fact>]
let ``MediaPacer stamps seq/ts/TWCC, serves NACK ring buffer, and paces via GCC bitrate`` () =
    let cfg = {
        MediaPacerConfig.defaultConfig with
            InitialBurstBytes = 1200.0
            MaxBurstBytes = 4000.0
            StartBitrateBps = 800_000.0 // 800 kbps * 1.25 pacing = 1 Mbps = 125 B/ms
            PacingFactor = 1.25
    }
    let pacer = MediaPacer(cfg)
    let ssrc = Ssrc.Create 0x42u
    pacer.ConfigureStream(ssrc, 65534us, 90000u)

    let pt = PayloadType.Create 100uy
    let payload = Array.init 1000 (fun i -> byte i)
    pacer.EnqueuePayload(ssrc, pt, false, payload, timestampIncrement = 3000u) |> ignore
    pacer.EnqueuePayload(ssrc, pt, false, payload, timestampIncrement = 3000u) |> ignore
    pacer.EnqueuePayload(ssrc, pt, true, payload, timestampIncrement = 3000u) |> ignore

    // At t=0: burst budget=1200B allows 1 packet (~1016B with header+TWCC ext)
    let batch1 = pacer.Drain(0.0)
    Assert.Single(batch1) |> ignore
    Assert.Equal(65534us, batch1.[0].Packet.Header.SequenceNumber)
    Assert.Equal(Some 0us, batch1.[0].TwccSeq)

    // At t=1ms: only +125B added (~309B budget) -> still cannot send 1016B packet
    Assert.Empty(pacer.Drain(1.0))

    // At t=20ms: +19ms * 125 B/ms = +2375B -> enough for remaining 2 packets!
    let batch2 = pacer.Drain(20.0)
    Assert.Equal(2, batch2.Length)
    Assert.Equal(65535us, batch2.[0].Packet.Header.SequenceNumber)
    Assert.Equal(0us, batch2.[1].Packet.Header.SequenceNumber)
    Assert.Equal(Some 1us, batch2.[0].TwccSeq)
    Assert.Equal(Some 2us, batch2.[1].TwccSeq)

    // NACK for seq 65535 re-queues packet at high priority
    let nack = { SenderSsrc = Ssrc.Create 99u; MediaSsrc = ssrc; Items = [ { PacketId = 65535us; BlpMask = 0us } ] }
    let queued = pacer.OnNack(nack)
    Assert.Equal(1, queued)

    let retx = pacer.Drain(40.0)
    Assert.Single(retx) |> ignore
    Assert.True(retx.[0].IsRetransmit)
    Assert.Equal(65535us, retx.[0].Packet.Header.SequenceNumber)
    Assert.Equal(Some 3us, retx.[0].TwccSeq)

    // GCC feedback reduces bitrate on loss
    let beforeBps = pacer.TargetBitrateBps
    let afterBps = pacer.OnLossFeedback(0.25)
    Assert.True(afterBps < beforeBps, $"Expected bitrate reduction on 25%% loss ({beforeBps} -> {afterBps})")

[<Fact>]
let ``JitterBuffer adapts target delay to jitter and enforces MaxBufferDepth`` () =
    let cfg = {
        JitterBufferConfig.defaultVideo with
            MaxBufferDepth = 4
            MinDelayMs = 10.0
            MaxDelayMs = 100.0
            InitialDelayMs = 10.0
    }
    let jb = JitterBuffer(cfg)
    // Push packets with large interarrival jitter (expected 33.3ms interval, actual alternating 5ms / 95ms)
    for i in 0 .. 9 do
        let arrMs = if i = 0 then 0.0 else float i * 33.33 + (if i % 2 = 1 then 40.0 else -20.0)
        let pkt = makeVideoPacket 1u 100uy (uint16 i) (uint32 i * 3000u) true [| 0x41uy; byte i |]
        jb.Push(pkt, arrMs)

    Assert.True(jb.JitterMs > 5.0, $"Expected jitter > 5ms, got {jb.JitterMs}")
    Assert.True(jb.TargetDelayMs > cfg.MinDelayMs, $"Expected adaptive delay > MinDelayMs, got {jb.TargetDelayMs}")
    Assert.True(jb.TargetDelayMs <= cfg.MaxDelayMs)
    Assert.True(jb.BufferedCount <= cfg.MaxBufferDepth)

[<Fact>]
let ``RtcpFeedbackEngine TWCC generation feeds MediaPacer GCC`` () =
    let engine = RtcpFeedbackEngine()
    let pacer = MediaPacer({ MediaPacerConfig.defaultConfig with InitialBurstBytes = 20000.0; MaxBurstBytes = 20000.0; StartBitrateBps = 2_000_000.0 })
    let ssrc = Ssrc.Create 0x77u
    let pt = PayloadType.Create 100uy

    // Send 25 packets with increasing queuing delay on receiver side so GCC detects Overusing
    let mutable sendMs = 0.0
    let mutable recvMs = 5.0
    for i in 0 .. 24 do
        pacer.EnqueuePayload(ssrc, pt, true, Array.zeroCreate 900, timestamp = uint32 i * 3000u) |> ignore
        let sent = pacer.Drain(sendMs)
        for p in sent do
            match p.TwccSeq with
            | Some twSeq -> engine.RecordTwccArrival(twSeq, recvMs)
            | None -> Assert.Fail("Expected TWCC seq stamped")
        sendMs <- sendMs + 10.0
        recvMs <- recvMs + 14.0 // +4ms queuing delay per 10ms packet -> overuse

    let fbOpt = engine.CreateTwccFeedback()
    Assert.True(fbOpt.IsSome)
    let beforeBps = pacer.TargetBitrateBps
    let afterBps = pacer.OnTwccFeedback(fbOpt.Value)
    Assert.True(afterBps < beforeBps, $"Expected GCC overuse backoff ({beforeBps} -> {afterBps})")
