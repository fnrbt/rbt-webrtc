module Rbt.WebRtc.Tests.JsepSdpTests

open Xunit
open Rbt.WebRtc
open Rbt.WebRtc.Sdp

let private testFingerprint label = {
    Algorithm = "sha-256"
    Value = sprintf "%s:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99" label
}

let private completeExchange (offerer: JsepSession) (answerer: JsepSession) (iceRestart: bool) =
    let offer =
        match offerer.CreateOffer(iceRestart) with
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
let ``SdpCodec parses new attributes and session-level inheritance`` () =
    let rawSdp =
        String.concat "\r\n" [
            "v=0"
            "o=- 12345 2 IN IP4 127.0.0.1"
            "s=-"
            "t=0 0"
            "c=IN IP4 198.51.100.10"
            "a=ice-ufrag:sessUfrag"
            "a=ice-pwd:sessPwd1234567890123456"
            "a=ice-lite"
            "a=fingerprint:sha-256 11:22:33:44"
            "a=setup:actpass"
            "a=group:BUNDLE 0 1"
            "m=video 9 UDP/TLS/RTP/SAVPF 96"
            "a=mid:0"
            "a=msid:streamA trackVideo"
            "a=rtpmap:96 VP8/90000"
            "a=rtcp-mux"
            "a=rtcp-rsize"
            "a=bundle-only"
            "a=candidate:1 1 udp 2130706431 198.51.100.10 50000 typ host"
            "a=end-of-candidates"
            "a=sendrecv"
            "m=application 9 UDP/DTLS/SCTP webrtc-datachannel"
            "a=mid:1"
            "a=sctp-port:5000"
            "a=max-message-size:262144"
        ]

    let parsed = SdpCodec.parse rawSdp
    Assert.True(parsed.IceLite)
    Assert.Equal(2, parsed.MediaSections.Length)

    let video = parsed.MediaSections.[0]
    Assert.Equal(Some "198.51.100.10", video.ConnectionAddress)
    Assert.Equal(Some "sessUfrag", video.IceUfrag)
    Assert.Equal(Some "sessPwd1234567890123456", video.IcePwd)
    Assert.Equal(Some "actpass", video.Setup)
    Assert.True(video.IceLite)
    Assert.True(video.RtcpMux)
    Assert.True(video.RtcpRsize)
    Assert.True(video.BundleOnly)
    Assert.True(video.EndOfCandidates)
    Assert.Equal< (string * string option) list >([ ("streamA", Some "trackVideo") ], video.Msids)
    Assert.Equal(1, video.Candidates.Length)
    Assert.Equal("host", video.Candidates.[0].CandidateType)
    Assert.Equal(50000, video.Candidates.[0].Port)

    let app = parsed.MediaSections.[1]
    Assert.Equal(MediaKind.Application, app.Kind)
    Assert.Equal(Some 5000, app.SctpPort)
    Assert.Equal(Some 262144, app.MaxMessageSize)
    Assert.Equal(Some "sessUfrag", app.IceUfrag)

[<Fact>]
let ``Offer and answer negotiation sets signaling states, setup roles, msid, and DataChannel`` () =
    let peerA = JsepSession(JsepConfig.createDefault (testFingerprint "A"))
    let peerB = JsepSession(JsepConfig.createDefault (testFingerprint "B"))

    Assert.Equal(SignalingState.Stable, peerA.SignalingState)
    Assert.True(peerA.AddTransceiver(Audio, SendRecv, trackId = "audioTrack1", streamIds = [ "stream1" ]) |> Result.isOk)
    Assert.True(peerA.AddTransceiver(Video, SendOnly, trackId = "videoTrack1", streamIds = [ "stream1" ]) |> Result.isOk)
    Assert.True(peerA.EnableDataChannel() |> Result.isOk)

    Assert.True(peerB.AddTransceiver(Audio, SendRecv, trackId = "bAudio", streamIds = [ "bStream" ]) |> Result.isOk)

    let offer = peerA.CreateOffer() |> Result.defaultValue { Type = Offer; Sdp = "" }
    Assert.True(peerA.SetLocalDescription(offer) |> Result.isOk)
    Assert.Equal(SignalingState.HaveLocalOffer, peerA.SignalingState)

    let parsedOffer = SdpCodec.parse offer.Sdp
    Assert.False(parsedOffer.IceLite)
    Assert.Equal(3, parsedOffer.MediaSections.Length)
    for m in parsedOffer.MediaSections do
        Assert.Equal(Some "actpass", m.Setup)
        Assert.False(m.IceLite)

    Assert.True(peerB.SetRemoteDescription(offer) |> Result.isOk)
    Assert.Equal(SignalingState.HaveRemoteOffer, peerB.SignalingState)

    let answer = peerB.CreateAnswer() |> Result.defaultValue { Type = Answer; Sdp = "" }
    let parsedAnswer = SdpCodec.parse answer.Sdp
    for m in parsedAnswer.MediaSections do
        // Offer had a=setup:actpass -> answer negotiates a=setup:active
        Assert.Equal(Some "active", m.Setup)
        Assert.False(m.IceLite)

    Assert.True(peerB.SetLocalDescription(answer) |> Result.isOk)
    Assert.Equal(SignalingState.Stable, peerB.SignalingState)
    Assert.True(peerA.SetRemoteDescription(answer) |> Result.isOk)
    Assert.Equal(SignalingState.Stable, peerA.SignalingState)

    // Verify msid & direction propagation
    Assert.Equal(Some TransceiverDirection.SendRecv, peerA.Transceivers.[0].CurrentDirection)
    Assert.Equal(Some TransceiverDirection.SendOnly, peerA.Transceivers.[1].CurrentDirection)
    Assert.Equal(Some "bAudio", peerA.Transceivers.[0].RemoteTrackId)
    Assert.Equal<string list>([ "bStream" ], peerA.Transceivers.[0].RemoteStreamIds)

    Assert.Equal(Some TransceiverDirection.SendRecv, peerB.Transceivers.[0].CurrentDirection)
    Assert.Equal(Some TransceiverDirection.RecvOnly, peerB.Transceivers.[1].CurrentDirection)
    Assert.Equal(Some "videoTrack1", peerB.Transceivers.[1].RemoteTrackId)
    Assert.Equal<string list>([ "stream1" ], peerB.Transceivers.[1].RemoteStreamIds)
    Assert.True(peerB.HasDataChannel)
    Assert.Equal(Some "2", peerB.DataChannelMid)

[<Fact>]
let ``Answer negotiates passive when remote offer is active and active when passive`` () =
    let peerB = JsepSession(JsepConfig.createDefault (testFingerprint "B"))
    let activeOfferSdp =
        String.concat "\r\n" [
            "v=0"
            "o=- 1 2 IN IP4 127.0.0.1"
            "s=-"
            "t=0 0"
            "m=audio 9 UDP/TLS/RTP/SAVPF 111"
            "c=IN IP4 127.0.0.1"
            "a=ice-ufrag:u1"
            "a=ice-pwd:p12345678901234567890"
            "a=fingerprint:sha-256 AA:BB"
            "a=setup:active"
            "a=mid:0"
            "a=rtpmap:111 opus/48000/2"
            "a=sendrecv"
            "m=video 9 UDP/TLS/RTP/SAVPF 96"
            "c=IN IP4 127.0.0.1"
            "a=ice-ufrag:u1"
            "a=ice-pwd:p12345678901234567890"
            "a=fingerprint:sha-256 AA:BB"
            "a=setup:passive"
            "a=mid:1"
            "a=rtpmap:96 VP8/90000"
            "a=sendrecv"
        ]
    Assert.True(peerB.SetRemoteDescription({ Type = Offer; Sdp = activeOfferSdp }) |> Result.isOk)
    let ans = peerB.CreateAnswer() |> Result.defaultValue { Type = Answer; Sdp = "" }
    let parsedAns = SdpCodec.parse ans.Sdp
    Assert.Equal(Some "passive", parsedAns.MediaSections.[0].Setup)
    Assert.Equal(Some "active", parsedAns.MediaSections.[1].Setup)

[<Fact>]
let ``Dynamic codec, rtcp-fb, and extmap intersection`` () =
    let offerer = JsepSession(JsepConfig.createDefault (testFingerprint "O"))
    let answerer = JsepSession(JsepConfig.createDefault (testFingerprint "A"))

    // Offerer offers all default video codecs (VP8, H264 42e01f, H264 42001f, VP9, RTX)
    Assert.True(offerer.AddTransceiver(Audio, SendRecv) |> Result.isOk)
    Assert.True(offerer.AddTransceiver(Video, SendRecv) |> Result.isOk)

    // Answerer restricts video preference to H264 constrained-baseline (42e01f) + RTX only, with subset of rtcp-fb
    let h264Only = {
        DefaultCodecs.h264ConstrainedBaseline with
            RtcpFb = [ "nack"; "nack pli" ]
    }
    let h264Rtx = DefaultCodecs.h264ConstrainedBaselineRtx
    Assert.True(answerer.AddTransceiver(Audio, SendRecv) |> Result.isOk)
    Assert.True(answerer.AddTransceiver(Video, SendRecv, codecPreferences = [ h264Only; h264Rtx ]) |> Result.isOk)

    let (_offer, answer) = completeExchange offerer answerer false
    let parsedAns = SdpCodec.parse answer.Sdp
    let audioAns = parsedAns.MediaSections.[0]
    let videoAns = parsedAns.MediaSections.[1]

    Assert.Equal<int list>([ 111 ], audioAns.PayloadTypes)
    Assert.Equal(Some 2, Map.tryFind 111 audioAns.RtpMapChannels)

    // Video answer must contain only H264 42e01f (100) and its RTX (101)
    Assert.Equal<int list>([ 100; 101 ], videoAns.PayloadTypes)
    Assert.Equal(Some ("H264", 90000), Map.tryFind 100 videoAns.RtpMaps)
    Assert.Equal<string list>([ "nack"; "nack pli" ], Map.find 100 videoAns.RtcpFb)
    Assert.Equal(3, videoAns.Extmaps.Length)

[<Fact>]
let ``Multi-track renegotiation preserves mid order and excludes stopped m-line from BUNDLE`` () =
    let peerA = JsepSession(JsepConfig.createDefault (testFingerprint "A"))
    let peerB = JsepSession(JsepConfig.createDefault (testFingerprint "B"))

    Assert.True(peerA.AddTransceiver(Audio, SendRecv, trackId = "a1", streamIds = [ "s1" ]) |> Result.isOk)
    Assert.True(peerA.AddTransceiver(Video, SendRecv, trackId = "v1", streamIds = [ "s1" ]) |> Result.isOk)
    let _ = completeExchange peerA peerB false

    // Verify initial mids
    Assert.Equal<string option list>([ Some "0"; Some "1" ], peerA.Transceivers |> List.map (fun t -> t.Mid))

    // Renegotiate: stop mid "1", add video v2 and DataChannel
    Assert.True(peerA.StopTransceiver("1") |> Result.isOk)
    Assert.True(peerA.AddTransceiver(Video, SendRecv, trackId = "v2", streamIds = [ "s2" ]) |> Result.isOk)
    Assert.True(peerA.EnableDataChannel() |> Result.isOk)

    let (reOffer, reAnswer) = completeExchange peerA peerB false
    let parsedOffer = SdpCodec.parse reOffer.Sdp
    let parsedAnswer = SdpCodec.parse reAnswer.Sdp

    // Exact mid order preserved across all 4 sections: 0, 1 (stopped), 2, 3
    let offerMids = parsedOffer.MediaSections |> List.choose (fun m -> m.Mid)
    let answerMids = parsedAnswer.MediaSections |> List.choose (fun m -> m.Mid)
    Assert.Equal<string list>([ "0"; "1"; "2"; "3" ], offerMids)
    Assert.Equal<string list>([ "0"; "1"; "2"; "3" ], answerMids)

    // Stopped section has port 0 and inactive, and is excluded from BUNDLE
    Assert.Equal(0, parsedOffer.MediaSections.[1].Port)
    Assert.Equal(Some "inactive", parsedOffer.MediaSections.[1].Direction)
    Assert.Equal(0, parsedAnswer.MediaSections.[1].Port)
    let bundle = parsedOffer.Groups |> List.find (fun (sem, _) -> sem = "BUNDLE") |> snd
    Assert.Equal<string list>([ "0"; "2"; "3" ], bundle)

[<Fact>]
let ``Rollback restores Stable state, transceivers, and ICE credentials`` () =
    let peerA = JsepSession(JsepConfig.createDefault (testFingerprint "A"))
    let peerB = JsepSession(JsepConfig.createDefault (testFingerprint "B"))

    Assert.True(peerA.AddTransceiver(Audio, SendRecv, trackId = "a1") |> Result.isOk)
    let _ = completeExchange peerA peerB false
    let stableUfragA = peerA.LocalIceCredentials.Ufrag

    // Local offer with ICE restart + extra transceiver, then rollback
    Assert.True(peerA.AddTransceiver(Video, SendRecv, trackId = "vTemp") |> Result.isOk)
    let restartOffer = peerA.CreateOffer(iceRestart = true) |> Result.defaultValue { Type = Offer; Sdp = "" }
    Assert.True(peerA.SetLocalDescription(restartOffer) |> Result.isOk)
    Assert.Equal(SignalingState.HaveLocalOffer, peerA.SignalingState)
    Assert.NotEqual<string>(stableUfragA, peerA.LocalIceCredentials.Ufrag)

    Assert.True(peerA.SetLocalDescription({ Type = Rollback; Sdp = "" }) |> Result.isOk)
    Assert.Equal(SignalingState.Stable, peerA.SignalingState)
    Assert.Equal(stableUfragA, peerA.LocalIceCredentials.Ufrag)
    Assert.Equal(None, peerA.Transceivers.[1].Mid)

    // Remote offer adding a new transceiver on peerB, then rollback on peerB
    let newOffer = peerA.CreateOffer() |> Result.defaultValue { Type = Offer; Sdp = "" }
    Assert.True(peerB.SetRemoteDescription(newOffer) |> Result.isOk)
    Assert.Equal(SignalingState.HaveRemoteOffer, peerB.SignalingState)
    Assert.Equal(2, peerB.Transceivers.Length)

    Assert.True(peerB.SetRemoteDescription({ Type = Rollback; Sdp = "" }) |> Result.isOk)
    Assert.Equal(SignalingState.Stable, peerB.SignalingState)
    Assert.Equal(1, peerB.Transceivers.Length)

[<Fact>]
let ``ICE restart rotates both offerer and answerer credentials`` () =
    let peerA = JsepSession(JsepConfig.createDefault (testFingerprint "A"))
    let peerB = JsepSession(JsepConfig.createDefault (testFingerprint "B"))
    Assert.True(peerA.AddTransceiver(Audio, SendRecv) |> Result.isOk)
    let _ = completeExchange peerA peerB false

    let ufragA1 = peerA.LocalIceCredentials.Ufrag
    let ufragB1 = peerB.LocalIceCredentials.Ufrag

    let _ = completeExchange peerA peerB true
    Assert.NotEqual<string>(ufragA1, peerA.LocalIceCredentials.Ufrag)
    Assert.NotEqual<string>(ufragB1, peerB.LocalIceCredentials.Ufrag)

[<Fact>]
let ``PrAnswer transitions and Closed state validation`` () =
    let offerer = JsepSession(JsepConfig.createDefault (testFingerprint "O"))
    let answerer = JsepSession(JsepConfig.createDefault (testFingerprint "A"))
    Assert.True(offerer.AddTransceiver(Audio, SendRecv) |> Result.isOk)

    let offer = offerer.CreateOffer() |> Result.defaultValue { Type = Offer; Sdp = "" }
    Assert.True(offerer.SetLocalDescription(offer) |> Result.isOk)
    Assert.True(answerer.SetRemoteDescription(offer) |> Result.isOk)

    let prAnswer =
        match answerer.CreateAnswer() with
        | Ok ans -> { Type = PrAnswer; Sdp = ans.Sdp }
        | Error e -> failwithf "CreateAnswer failed: %A" e
    Assert.True(answerer.SetLocalDescription(prAnswer) |> Result.isOk)
    Assert.Equal(SignalingState.HaveLocalPrAnswer, answerer.SignalingState)
    Assert.True(offerer.SetRemoteDescription(prAnswer) |> Result.isOk)
    Assert.Equal(SignalingState.HaveRemotePrAnswer, offerer.SignalingState)

    let finalAns = answerer.CreateAnswer() |> Result.defaultValue { Type = Answer; Sdp = "" }
    Assert.True(answerer.SetLocalDescription(finalAns) |> Result.isOk)
    Assert.True(offerer.SetRemoteDescription(finalAns) |> Result.isOk)
    Assert.Equal(SignalingState.Stable, answerer.SignalingState)
    Assert.Equal(SignalingState.Stable, offerer.SignalingState)

    offerer.Close()
    Assert.Equal(SignalingState.Closed, offerer.SignalingState)
    Assert.True(offerer.CreateOffer() |> Result.isError)
    Assert.True(offerer.AddTransceiver(Video, SendRecv) |> Result.isError)
