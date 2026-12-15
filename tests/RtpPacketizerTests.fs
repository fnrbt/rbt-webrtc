module Rbt.WebRtc.Tests.RtpPacketizerTests

open System
open Xunit
open Rbt.WebRtc
open Rbt.WebRtc.Rtp

let private stripAndSplitAnnexB (annexB: byte array) =
    H264Packetizer.splitNals annexB

[<Fact>]
let ``H264 single-NAL packetize and depacketize roundtrip`` () =
    let sps = [| 0x67uy; 0x4Duy; 0x40uy; 0x2Auy; 0x96uy; 0x54uy |]
    let annexB = Array.concat [ [| 0uy; 0uy; 0uy; 1uy |]; sps ]

    let pkts = H264Packetizer.packetizePayloads 1100 annexB
    Assert.Single(pkts) |> ignore
    let payload, marker = pkts.[0]
    Assert.True(marker, "Single-NAL access unit must set Marker")
    Assert.Equal<byte array>(sps, payload)

    let depkt = H264Depacketizer()
    let frame = depkt.HandlePacket(payload, 100us, 90000u, marker)
    Assert.True(frame.IsSome)
    Assert.Equal<byte array>(sps, (stripAndSplitAnnexB frame.Value).[0])

[<Fact>]
let ``H264 multi-NAL STAP-A aggregation and depacketizer roundtrip`` () =
    let sps = [| 0x67uy; 0x4Duy; 0x40uy; 0x2Auy; 0x96uy; 0x54uy |]
    let pps = [| 0x68uy; 0xEEuy; 0x3Cuy; 0x80uy |]
    let sei = [| 0x06uy; 0x05uy; 0x04uy; 0xAAuy; 0xBBuy; 0xCCuy; 0xDDuy |]
    let annexB =
        Array.concat [
            [| 0uy; 0uy; 0uy; 1uy |]; sps
            [| 0uy; 0uy; 1uy |]; pps
            [| 0uy; 0uy; 0uy; 1uy |]; sei
        ]

    let pkts = H264Packetizer.packetizePayloads 1100 annexB
    Assert.Single(pkts) |> ignore
    let payload, marker = pkts.[0]
    Assert.True(marker)
    // STAP-A NAL type = 24
    Assert.Equal(24uy, payload.[0] &&& 0x1Fuy)

    let depkt = H264Depacketizer()
    let frame = depkt.HandlePacket(payload, 1us, 180000u, marker)
    Assert.True(frame.IsSome)
    let nals = stripAndSplitAnnexB frame.Value
    Assert.Equal(3, nals.Length)
    Assert.Equal<byte array>(sps, nals.[0])
    Assert.Equal<byte array>(pps, nals.[1])
    Assert.Equal<byte array>(sei, nals.[2])

[<Fact>]
let ``H264 multi-NAL plus FU-A fragmented keyframe roundtrip`` () =
    let sps = [| 0x67uy; 0x4Duy; 0x40uy; 0x2Auy; 0x96uy; 0x54uy |]
    let pps = [| 0x68uy; 0xEEuy; 0x3Cuy; 0x80uy |]
    // Large IDR NAL (3000 bytes) forcing FU-A fragmentation at MTU=1100
    let idr = Array.init 3000 (fun i -> if i = 0 then 0x65uy else byte (i &&& 0xFF))
    let annexB =
        Array.concat [
            [| 0uy; 0uy; 0uy; 1uy |]; sps
            [| 0uy; 0uy; 0uy; 1uy |]; pps
            [| 0uy; 0uy; 0uy; 1uy |]; idr
        ]

    let packetizer = H264Packetizer(mtu = 1100, payloadType = PayloadType.Create 100uy, ssrc = Ssrc.Create 0x1234u, initialSeq = 500us)
    let rtpPkts = packetizer.Packetize(annexB, 270000u)

    // Expect: 1 STAP-A (SPS+PPS) + 3 FU-A fragments (2999 bytes / 1098 = 3)
    Assert.Equal(4, rtpPkts.Length)
    for i in 0 .. rtpPkts.Length - 1 do
        let p = rtpPkts.[i]
        Assert.True(p.Payload.Length <= 1100, $"Packet {i} exceeded MTU")
        Assert.Equal((i = rtpPkts.Length - 1), p.Header.Marker)
        Assert.Equal(500us + uint16 i, p.Header.SequenceNumber)

    // Verify FU-A S and E bits on fragments
    let fu0 = rtpPkts.[1].Payload.Span
    let fu1 = rtpPkts.[2].Payload.Span
    let fu2 = rtpPkts.[3].Payload.Span
    Assert.Equal(28uy, fu0.[0] &&& 0x1Fuy)
    Assert.Equal(0x80uy, fu0.[1] &&& 0xC0uy) // S=1, E=0
    Assert.Equal(0x00uy, fu1.[1] &&& 0xC0uy) // S=0, E=0
    Assert.Equal(0x40uy, fu2.[1] &&& 0xC0uy) // S=0, E=1

    let depkt = H264Depacketizer()
    let mutable assembled : byte array option = None
    for pkt in rtpPkts do
        assembled <- depkt.HandlePacket(pkt.Payload.ToArray(), pkt.Header.SequenceNumber, pkt.Header.Timestamp, pkt.Header.Marker)

    Assert.True(assembled.IsSome)
    let nals = stripAndSplitAnnexB assembled.Value
    Assert.Equal(3, nals.Length)
    Assert.Equal<byte array>(sps, nals.[0])
    Assert.Equal<byte array>(pps, nals.[1])
    Assert.Equal<byte array>(idr, nals.[2])

[<Fact>]
let ``VP8 fragmented keyframe packetize and Vp8Depacketizer roundtrip`` () =
    // Build a synthetic VP8 keyframe (frame_tag bit0=0, start_code 9D 01 2A, 1280x720)
    let frame = Array.init 2800 (fun i -> byte (i * 7 &&& 0xFF))
    frame.[0] <- 0x10uy // keyframe bit 0 = 0
    frame.[1] <- 0x00uy
    frame.[2] <- 0x00uy
    frame.[3] <- 0x9Duy
    frame.[4] <- 0x01uy
    frame.[5] <- 0x2Auy
    frame.[6] <- byte (1280 &&& 0xFF)
    frame.[7] <- byte (1280 >>> 8)
    frame.[8] <- byte (720 &&& 0xFF)
    frame.[9] <- byte (720 >>> 8)

    let packetizer = Vp8Packetizer(mtu = 1100, usePictureId = true, initialPictureId = 300us, initialSeq = 10us)
    let rtpPkts = packetizer.Packetize(frame, 90000u)

    Assert.True(rtpPkts.Length >= 3)
    for i in 0 .. rtpPkts.Length - 1 do
        let p = rtpPkts.[i]
        let span = p.Payload.Span
        Assert.True(p.Payload.Length <= 1100)
        // S bit only on first packet
        Assert.Equal((i = 0), (span.[0] &&& 0x10uy) <> 0uy)
        // X bit set (PictureID present)
        Assert.True((span.[0] &&& 0x80uy) <> 0uy)
        // Marker only on last packet
        Assert.Equal((i = rtpPkts.Length - 1), p.Header.Marker)

    let depkt = Vp8Depacketizer()
    let mutable outFrame : Vp8Frame option = None
    for pkt in rtpPkts do
        outFrame <- depkt.HandlePacket(pkt.Payload.Span, pkt.Header.SequenceNumber, pkt.Header.Timestamp, pkt.Header.Marker)

    Assert.True(outFrame.IsSome)
    let f = outFrame.Value
    Assert.True(f.IsKeyframe)
    Assert.Equal(1280, f.Width)
    Assert.Equal(720, f.Height)
    Assert.Equal(90000u, f.Timestamp)
    Assert.Equal<byte array>(frame, f.Data)

[<Fact>]
let ``Opus RFC 7587 packetizer advances 48kHz timestamps and wraps sequence`` () =
    let ssrc = Ssrc.Create 0xAABBCCDDu
    let p = OpusPacketizer(PayloadType.Create 111uy, ssrc, initialSeq = 65534us, initialTimestamp = 1000u)

    // TOC byte config=1 (SILK NB 20ms, code=0) -> 960 samples at 48kHz
    let frame20ms = [| 0x08uy; 0x01uy; 0x02uy; 0x03uy |]
    // TOC byte config=16 (CELT FB 2.5ms? wait config=17 -> 5ms=240, config=0 -> 10ms=480)
    let frame10ms = [| 0x00uy; 0xAAuy; 0xBBuy |]

    let pkt0 = p.Packetize(frame20ms, marker = true)
    let pkt1 = p.Packetize(frame10ms)
    let pkt2 = p.Packetize(frame20ms, frameSamples = 1920u)

    Assert.Equal(65534us, pkt0.Header.SequenceNumber)
    Assert.Equal(1000u, pkt0.Header.Timestamp)
    Assert.True(pkt0.Header.Marker)
    Assert.Equal<byte array>(frame20ms, pkt0.Payload.ToArray())

    Assert.Equal(65535us, pkt1.Header.SequenceNumber)
    Assert.Equal(1960u, pkt1.Header.Timestamp)
    Assert.False(pkt1.Header.Marker)

    Assert.Equal(0us, pkt2.Header.SequenceNumber)
    Assert.Equal(2440u, pkt2.Header.Timestamp)
    Assert.Equal(4360u, p.Timestamp)
    Assert.Equal(1us, p.SequenceNumber)

[<Fact>]
let ``VP8 single-byte descriptor roundtrip through Vp8Depacketizer`` () =
    let frame = Array.init 1500 (fun i -> byte (i &&& 0xFF))
    frame.[0] <- 0x10uy // keyframe bit0=0
    frame.[3] <- 0x9Duy; frame.[4] <- 0x01uy; frame.[5] <- 0x2Auy
    frame.[6] <- 0x80uy; frame.[7] <- 0x02uy // 640
    frame.[8] <- 0xE0uy; frame.[9] <- 0x01uy // 480

    let packetizer = Vp8Packetizer(mtu = 600, usePictureId = false)
    let pkts = packetizer.Packetize(frame, 180000u)
    Assert.Equal(3, pkts.Length)
    Assert.Equal(0x10uy, pkts.[0].Payload.Span.[0])
    Assert.Equal(0x00uy, pkts.[1].Payload.Span.[0])
    Assert.Equal(0x00uy, pkts.[2].Payload.Span.[0])

    let depkt = Vp8Depacketizer()
    let mutable res = None
    for p in pkts do
        res <- depkt.HandlePacket(p.Payload.Span, p.Header.SequenceNumber, p.Header.Timestamp, p.Header.Marker)
    Assert.True(res.IsSome)
    Assert.Equal(640, res.Value.Width)
    Assert.Equal(480, res.Value.Height)
    Assert.Equal<byte array>(frame, res.Value.Data)
