module Rbt.WebRtc.Tests.BidirectionalPeerTests

open System
open System.Collections.Concurrent
open System.Text
open System.Threading
open Xunit
open Rbt.WebRtc
open Rbt.WebRtc.Rtp
open Rbt.WebRtc.Ice
open Rbt.WebRtc.Dtls
open Rbt.WebRtc.Sctp
open Rbt.WebRtc.Sdp
open Rbt.WebRtc.Peer

let private waitUntil (timeoutMs: int) (pred: unit -> bool) =
    let deadline = Environment.TickCount64 + int64 timeoutMs
    while not (pred ()) && Environment.TickCount64 < deadline do
        Thread.Sleep(15)
    pred ()

let private testLoopbackConfig () =
    { BidirectionalPeerConfig.loopbackConfig with
        VideoJitterConfig = Some { JitterBufferConfig.defaultVideo with InitialDelayMs = 15.0; MinDelayMs = 10.0 }
        AudioJitterConfig = Some { JitterBufferConfig.defaultAudio with InitialDelayMs = 15.0; MinDelayMs = 10.0 }
        RtcpIntervalMs = 80
        FeedbackIntervalMs = 20
        PacerIntervalMs = 5
        SctpTickIntervalMs = 10
        JitterPollIntervalMs = 5 }

let private wireTrickle (a: BidirectionalPeer) (b: BidirectionalPeer) =
    a.OnIceCandidate <- fun (cand, mid) -> b.AddIceCandidate(cand, mid) |> ignore
    b.OnIceCandidate <- fun (cand, mid) -> a.AddIceCandidate(cand, mid) |> ignore

let private exchangeOfferAnswer (offerer: BidirectionalPeer) (answerer: BidirectionalPeer) (iceRestart: bool) =
    let offer =
        match offerer.CreateOffer(iceRestart = iceRestart) with
        | Ok d -> d
        | Error e -> failwithf "CreateOffer failed: %A" e
    match offerer.SetLocalDescription(offer) with
    | Ok () -> ()
    | Error e -> failwithf "Offerer SetLocalDescription failed: %A" e
    match answerer.SetRemoteDescription(offer) with
    | Ok () -> ()
    | Error e -> failwithf "Answerer SetRemoteDescription failed: %A" e
    let answer =
        match answerer.CreateAnswer() with
        | Ok d -> d
        | Error e -> failwithf "CreateAnswer failed: %A" e
    match answerer.SetLocalDescription(answer) with
    | Ok () -> ()
    | Error e -> failwithf "Answerer SetLocalDescription failed: %A" e
    match offerer.SetRemoteDescription(answer) with
    | Ok () -> ()
    | Error e -> failwithf "Offerer SetRemoteDescription failed: %A" e
    (offer, answer)

[<Fact>]
let ``BidirectionalPeer DataChannel text, binary, 64KB fragmented roundtrip and RE-CONFIG close over loopback UDP`` () =
    use offerer = new BidirectionalPeer(testLoopbackConfig ())
    use answerer = new BidirectionalPeer(testLoopbackConfig ())
    wireTrickle offerer answerer

    let offererOpened = ConcurrentQueue<uint16 * string * string>()
    let answererOpened = ConcurrentQueue<uint16 * string * string>()
    let offererMessages = ConcurrentQueue<uint16 * byte array * bool>()
    let answererMessages = ConcurrentQueue<uint16 * byte array * bool>()
    let offererClosed = ConcurrentQueue<uint16>()
    let answererClosed = ConcurrentQueue<uint16>()
    let errors = ConcurrentQueue<WebRtcError>()

    offerer.OnDataChannelOpen <- fun ev -> offererOpened.Enqueue ev
    answerer.OnDataChannelOpen <- fun ev -> answererOpened.Enqueue ev
    offerer.OnDataChannelMessage <- fun ev -> offererMessages.Enqueue ev
    answerer.OnDataChannelMessage <- fun ev -> answererMessages.Enqueue ev
    offerer.OnDataChannelClose <- fun dcId -> offererClosed.Enqueue dcId
    answerer.OnDataChannelClose <- fun dcId -> answererClosed.Enqueue dcId
    offerer.OnError <- fun e -> errors.Enqueue e
    answerer.OnError <- fun e -> errors.Enqueue e

    // Create DataChannel before offer
    let dcId =
        match offerer.CreateDataChannel("chat-and-bulk", DataChannelOptions.Default) with
        | Ok id -> id
        | Error e -> failwithf "CreateDataChannel failed: %A" e

    exchangeOfferAnswer offerer answerer false |> ignore

    Assert.True(
        waitUntil 8000 (fun () ->
            offerer.ConnectionState = PeerConnectionState.Connected &&
            answerer.ConnectionState = PeerConnectionState.Connected),
        $"Peers did not connect: offerer={offerer.ConnectionState} answerer={answerer.ConnectionState}")

    Assert.True(waitUntil 5000 (fun () -> not offererOpened.IsEmpty && not answererOpened.IsEmpty), "DataChannel did not open on both peers")
    let _, (ansDcId, ansLabel, _) = answererOpened.TryDequeue()
    Assert.Equal("chat-and-bulk", ansLabel)

    // 1. Text roundtrip (offerer -> answerer, then answerer -> offerer)
    let textOut = Encoding.UTF8.GetBytes "hello bidirectional webrtc!"
    Assert.True(offerer.SendDataChannel(dcId, textOut, false) |> Result.isOk)
    Assert.True(waitUntil 3000 (fun () -> not answererMessages.IsEmpty))
    let _, (rxId1, rxData1, rxBin1) = answererMessages.TryDequeue()
    Assert.Equal(ansDcId, rxId1)
    Assert.False(rxBin1)
    Assert.Equal<byte[]>(textOut, rxData1)

    let textReply = Encoding.UTF8.GetBytes "pong from answerer"
    Assert.True(answerer.SendDataChannel(ansDcId, textReply, false) |> Result.isOk)
    Assert.True(waitUntil 3000 (fun () -> not offererMessages.IsEmpty))
    let _, (rxId2, rxData2, rxBin2) = offererMessages.TryDequeue()
    Assert.Equal(dcId, rxId2)
    Assert.False(rxBin2)
    Assert.Equal<byte[]>(textReply, rxData2)

    // 2. Binary small payload
    let binSmall = [| 1uy; 2uy; 3uy; 254uy; 255uy |]
    Assert.True(offerer.SendDataChannel(dcId, binSmall, true) |> Result.isOk)
    Assert.True(waitUntil 3000 (fun () -> not answererMessages.IsEmpty))
    let _, (_, rxBinSmall, isBinSmall) = answererMessages.TryDequeue()
    Assert.True(isBinSmall)
    Assert.Equal<byte[]>(binSmall, rxBinSmall)

    // 3. 64KB fragmented binary payload roundtrip
    let payload64K = Array.init 65536 (fun i -> byte ((i * 29 + 11) &&& 0xFF))
    Assert.True(offerer.SendDataChannel(dcId, payload64K, true) |> Result.isOk)
    Assert.True(waitUntil 8000 (fun () -> not answererMessages.IsEmpty), "Timed out waiting for 64KB DataChannel message")
    let _, (_, rx64K, isBin64K) = answererMessages.TryDequeue()
    Assert.True(isBin64K)
    Assert.Equal<byte[]>(payload64K, rx64K)
    Assert.True(waitUntil 3000 (fun () -> offerer.GetDataChannelBufferedAmount(dcId) = 0UL))

    // 4. CloseDataChannel via RFC 6525 RE-CONFIG
    Assert.True(offerer.CloseDataChannel(dcId) |> Result.isOk)
    Assert.True(waitUntil 5000 (fun () -> not offererClosed.IsEmpty && not answererClosed.IsEmpty), "DataChannel RE-CONFIG close did not propagate")
    let _, closedOff = offererClosed.TryDequeue()
    let _, closedAns = answererClosed.TryDequeue()
    Assert.Equal(dcId, closedOff)
    Assert.Equal(ansDcId, closedAns)
    Assert.Empty(errors)

[<Fact>]
let ``BidirectionalPeer H.264 Annex-B keyframe and P-frame roundtrip through SRTP and JitterBuffer`` () =
    use offerer = new BidirectionalPeer(testLoopbackConfig ())
    use answerer = new BidirectionalPeer(testLoopbackConfig ())
    wireTrickle offerer answerer

    let rxVideoFrames = ConcurrentQueue<string * Codec * byte array * uint32 * bool>()
    let rxTracks = ConcurrentQueue<Transceiver>()
    answerer.OnVideoFrame <- fun frame -> rxVideoFrames.Enqueue frame
    answerer.OnTrack <- fun t -> rxTracks.Enqueue t

    let videoTx =
        match offerer.AddTransceiver(Video, SendRecv, trackId = "cam0", streamIds = [ "stream0" ]) with
        | Ok t -> t
        | Error e -> failwithf "AddTransceiver failed: %A" e
    Assert.True(answerer.AddTransceiver(Video, SendRecv, trackId = "cam1", streamIds = [ "stream1" ]) |> Result.isOk)

    exchangeOfferAnswer offerer answerer false |> ignore
    let mid = videoTx.Mid.Value

    Assert.True(
        waitUntil 8000 (fun () ->
            offerer.ConnectionState = PeerConnectionState.Connected &&
            answerer.ConnectionState = PeerConnectionState.Connected))
    Assert.False(rxTracks.IsEmpty)

    // Keyframe: SPS + PPS + 2600B IDR (exercises STAP-A + FU-A fragmentation)
    let sps = [| 0x67uy; 0x42uy; 0xE0uy; 0x1Fuy; 0xDAuy |]
    let pps = [| 0x68uy; 0xCEuy; 0x3Cuy; 0x80uy |]
    let idr = Array.init 2600 (fun i -> if i = 0 then 0x65uy else byte ((i * 13 + 5) &&& 0xFF))
    let startCode = [| 0uy; 0uy; 0uy; 1uy |]
    let keyAnnexB = Array.concat [ startCode; sps; startCode; pps; startCode; idr ]

    Assert.True(offerer.SendVideoFrame(mid, Codec.H264, keyAnnexB, 90000u, true) |> Result.isOk)

    // Wait briefly then send a P-frame (1500B -> FU-A)
    Thread.Sleep(25)
    let pframe = Array.init 1500 (fun i -> if i = 0 then 0x41uy else byte ((i * 7 + 9) &&& 0xFF))
    let pAnnexB = Array.concat [ startCode; pframe ]
    Assert.True(offerer.SendVideoFrame(mid, Codec.H264, pAnnexB, 93000u, false) |> Result.isOk)

    Assert.True(waitUntil 5000 (fun () -> rxVideoFrames.Count >= 2), $"Expected 2 video frames, got {rxVideoFrames.Count}")

    let _, (rxMid1, rxCodec1, rxBytes1, rxTs1, rxKf1) = rxVideoFrames.TryDequeue()
    Assert.Equal(mid, rxMid1)
    Assert.Equal(Codec.H264, rxCodec1)
    Assert.Equal(90000u, rxTs1)
    Assert.True(rxKf1)
    let rxNals1 = H264Packetizer.splitNals rxBytes1
    Assert.Equal(3, rxNals1.Length)
    Assert.Equal<byte[]>(sps, rxNals1.[0])
    Assert.Equal<byte[]>(pps, rxNals1.[1])
    Assert.Equal<byte[]>(idr, rxNals1.[2])

    let _, (rxMid2, rxCodec2, rxBytes2, rxTs2, rxKf2) = rxVideoFrames.TryDequeue()
    Assert.Equal(mid, rxMid2)
    Assert.Equal(Codec.H264, rxCodec2)
    Assert.Equal(93000u, rxTs2)
    Assert.False(rxKf2)
    let rxNals2 = H264Packetizer.splitNals rxBytes2
    Assert.Single(rxNals2) |> ignore
    Assert.Equal<byte[]>(pframe, rxNals2.[0])

[<Fact>]
let ``BidirectionalPeer Opus audio roundtrip and GetStats non-zero counts`` () =
    use offerer = new BidirectionalPeer(testLoopbackConfig ())
    use answerer = new BidirectionalPeer(testLoopbackConfig ())
    wireTrickle offerer answerer

    let rxAudio = ConcurrentQueue<string * byte array * uint32>()
    answerer.OnAudioFrame <- fun f -> rxAudio.Enqueue f

    let audioTx =
        match offerer.AddTransceiver(Audio, SendRecv, trackId = "mic0", streamIds = [ "stream0" ]) with
        | Ok t -> t
        | Error e -> failwithf "AddTransceiver failed: %A" e
    Assert.True(answerer.AddTransceiver(Audio, RecvOnly) |> Result.isOk)

    exchangeOfferAnswer offerer answerer false |> ignore
    let mid = audioTx.Mid.Value

    Assert.True(
        waitUntil 8000 (fun () ->
            offerer.ConnectionState = PeerConnectionState.Connected &&
            answerer.ConnectionState = PeerConnectionState.Connected))

    // Send 4 Opus frames (TOC 0xF8 = 20ms frame)
    let opusFrames = [
        for i in 0 .. 3 ->
            let frame = Array.init 64 (fun j -> if j = 0 then 0xF8uy else byte ((i * 37 + j) &&& 0xFF))
            let ts = uint32 i * 960u
            (frame, ts)
    ]

    for (frame, ts) in opusFrames do
        Assert.True(offerer.SendAudioFrame(mid, frame, ts) |> Result.isOk)
        Thread.Sleep(22)

    Assert.True(waitUntil 5000 (fun () -> rxAudio.Count >= 4), $"Expected 4 Opus frames, got {rxAudio.Count}")
    for (expectedBytes, expectedTs) in opusFrames do
        let _, (rxMid, rxBytes, rxTs) = rxAudio.TryDequeue()
        Assert.Equal(mid, rxMid)
        Assert.Equal(expectedTs, rxTs)
        Assert.Equal<byte[]>(expectedBytes, rxBytes)

    // Verify GetStats() has non-zero outbound/inbound RTP and candidate pair stats
    Assert.True(waitUntil 1000 (fun () ->
        let oStats = offerer.GetStats()
        let aStats = answerer.GetStats()
        not oStats.OutboundRtp.IsEmpty &&
        not aStats.InboundRtp.IsEmpty &&
        not oStats.CandidatePairs.IsEmpty))

    let offererStats = offerer.GetStats()
    let answererStats = answerer.GetStats()
    Assert.True(offererStats.OutboundRtp |> List.exists (fun s -> s.Kind = Audio && s.PacketsSent >= 4UL && s.BytesSent > 0UL))
    Assert.True(answererStats.InboundRtp |> List.exists (fun s -> s.Kind = Audio && s.PacketsReceived >= 4UL && s.BytesReceived > 0UL && s.FramesDecoded >= 4UL))
    Assert.True(offererStats.CandidatePairs |> List.exists (fun p -> p.Nominated))

[<Fact>]
let ``BidirectionalPeer mid-call AddTransceiver renegotiation and RestartIce over loopback UDP`` () =
    use offerer = new BidirectionalPeer(testLoopbackConfig ())
    use answerer = new BidirectionalPeer(testLoopbackConfig ())
    wireTrickle offerer answerer

    let mutable negotiationNeededCount = 0
    offerer.OnNegotiationNeeded <- fun () -> Interlocked.Increment(&negotiationNeededCount) |> ignore

    let rxVideo = ConcurrentQueue<string * Codec * byte array * uint32 * bool>()
    let rxAudio = ConcurrentQueue<string * byte array * uint32>()
    let rxTracks = ConcurrentQueue<Transceiver>()
    answerer.OnVideoFrame <- fun f -> rxVideo.Enqueue f
    answerer.OnAudioFrame <- fun f -> rxAudio.Enqueue f
    answerer.OnTrack <- fun t -> rxTracks.Enqueue t

    let videoTx =
        match offerer.AddTransceiver(Video, SendRecv, trackId = "cam0", streamIds = [ "s0" ]) with
        | Ok t -> t
        | Error e -> failwithf "AddTransceiver video failed: %A" e
    Assert.True(offerer.CreateDataChannel("ctrl") |> Result.isOk)

    exchangeOfferAnswer offerer answerer false |> ignore
    Assert.True(
        waitUntil 8000 (fun () ->
            offerer.ConnectionState = PeerConnectionState.Connected &&
            answerer.ConnectionState = PeerConnectionState.Connected))

    let initialUfragOfferer = offerer.IceAgent.LocalUfrag
    let initialUfragAnswerer = answerer.IceAgent.LocalUfrag

    // 1. Mid-call renegotiation: add an Audio transceiver after Connected
    let beforeNeg = negotiationNeededCount
    let audioTx =
        match offerer.AddTransceiver(Audio, SendRecv, trackId = "mic-added", streamIds = [ "s0" ]) with
        | Ok t -> t
        | Error e -> failwithf "Mid-call AddTransceiver audio failed: %A" e
    Assert.True(negotiationNeededCount > beforeNeg, "Expected OnNegotiationNeeded on mid-call AddTransceiver")

    exchangeOfferAnswer offerer answerer false |> ignore
    let audioMid = audioTx.Mid.Value
    Assert.True(waitUntil 2000 (fun () -> rxTracks |> Seq.exists (fun t -> t.Mid = Some audioMid)))

    let opusPkt = Array.init 48 (fun i -> if i = 0 then 0xF8uy else byte (i + 1))
    Assert.True(offerer.SendAudioFrame(audioMid, opusPkt, 48000u) |> Result.isOk)
    Assert.True(waitUntil 4000 (fun () -> not rxAudio.IsEmpty), "Did not receive audio on mid-call renegotiated transceiver")
    let _, (gotAudioMid, gotOpus, gotTs) = rxAudio.TryDequeue()
    Assert.Equal(audioMid, gotAudioMid)
    Assert.Equal(48000u, gotTs)
    Assert.Equal<byte[]>(opusPkt, gotOpus)

    // 2. ICE Restart mid-call
    let beforeRestartNeg = negotiationNeededCount
    offerer.RestartIce()
    Assert.True(negotiationNeededCount > beforeRestartNeg, "Expected OnNegotiationNeeded after RestartIce()")
    Assert.NotEqual<string>(initialUfragOfferer, offerer.IceAgent.LocalUfrag)

    exchangeOfferAnswer offerer answerer true |> ignore
    Assert.NotEqual<string>(initialUfragAnswerer, answerer.IceAgent.LocalUfrag)

    Assert.True(
        waitUntil 8000 (fun () ->
            offerer.IceConnectionState = IceState.Connected &&
            answerer.IceConnectionState = IceState.Connected &&
            offerer.ConnectionState = PeerConnectionState.Connected &&
            answerer.ConnectionState = PeerConnectionState.Connected),
        $"Peers did not reconnect after ICE restart: offererIce={offerer.IceConnectionState} answererIce={answerer.IceConnectionState}")

    // Verify media continues flowing after ICE restart over existing DTLS-SRTP context
    let videoMid = videoTx.Mid.Value
    let idr = Array.init 900 (fun i -> if i = 0 then 0x65uy else byte (i &&& 0xFF))
    let annexB = Array.concat [ [| 0uy; 0uy; 0uy; 1uy |]; idr ]
    Assert.True(offerer.SendVideoFrame(videoMid, Codec.H264, annexB, 180000u, true) |> Result.isOk)
    Assert.True(waitUntil 4000 (fun () -> not rxVideo.IsEmpty), "Did not receive video after ICE restart")
    let _, (gotVidMid, _, gotVidBytes, gotVidTs, gotKf) = rxVideo.TryDequeue()
    Assert.Equal(videoMid, gotVidMid)
    Assert.Equal(180000u, gotVidTs)
    Assert.True(gotKf)
    Assert.Equal<byte[]>(idr, (H264Packetizer.splitNals gotVidBytes).[0])

[<Fact>]
let ``BidirectionalPeer rejects tampered remote DTLS fingerprint`` () =
    use offerer = new BidirectionalPeer(testLoopbackConfig ())
    use answerer = new BidirectionalPeer(testLoopbackConfig ())
    wireTrickle offerer answerer

    let offererErrs = ConcurrentQueue<WebRtcError>()
    offerer.OnError <- fun e -> offererErrs.Enqueue e

    Assert.True(offerer.CreateDataChannel("secure") |> Result.isOk)
    let offer = offerer.CreateOffer() |> Result.defaultWith (fun e -> failwithf "%A" e)
    Assert.True(offerer.SetLocalDescription(offer) |> Result.isOk)
    Assert.True(answerer.SetRemoteDescription(offer) |> Result.isOk)
    let answer = answerer.CreateAnswer() |> Result.defaultWith (fun e -> failwithf "%A" e)
    Assert.True(answerer.SetLocalDescription(answer) |> Result.isOk)

    // Tamper answerer's fingerprint in SDP
    let wrongFp = "00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF"
    let tamperedSdp = answer.Sdp.Replace(answerer.LocalFingerprint.Value, wrongFp)
    Assert.True(offerer.SetRemoteDescription(Answer, tamperedSdp) |> Result.isOk)

    Assert.True(
        waitUntil 8000 (fun () ->
            offerer.ConnectionState = PeerConnectionState.Failed &&
            not offererErrs.IsEmpty),
        $"Expected Failed connection state on mismatched fingerprint, got {offerer.ConnectionState}")
