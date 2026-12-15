module Rbt.WebRtc.Tests.SctpFullTests

open System
open Xunit
open Rbt.WebRtc.Sctp

let private establishPair () =
    let client = SctpAssociation(5000us, 5000us)
    let server = SctpAssociation(5000us, 5000us)

    let init = client.CreateInit()
    let initAck = server.HandlePacket(ReadOnlySpan(init)).Value
    let cookieEcho = client.HandlePacket(ReadOnlySpan(initAck)).Value
    let cookieAck = server.HandlePacket(ReadOnlySpan(cookieEcho)).Value
    let resp = client.HandlePacket(ReadOnlySpan(cookieAck))
    Assert.True(resp.IsNone)
    Assert.Equal(SctpState.SctpEstablished, client.State)
    Assert.Equal(SctpState.SctpEstablished, server.State)
    (client, server)

let private drainEvents (assoc: SctpAssociation) =
    let mutable ev = Unchecked.defaultof<SctpEvent>
    [
        while assoc.Events.TryDequeue(&ev) do
            yield ev
    ]

[<Fact>]
let ``SCTP 64KB fragmented message roundtrip reassembles cleanly`` () =
    let client, server = establishPair ()
    let _ = drainEvents client
    let _ = drainEvents server

    let sid, dcepOpen = client.CreateDataChannel "bulk" "" true
    let dcepAckSack = server.HandlePacket(ReadOnlySpan(dcepOpen)).Value
    ignore (client.HandlePacket(ReadOnlySpan(dcepAckSack)))
    let ackPkt = server.SendDcep sid [| DcepType.DATA_CHANNEL_ACK |]
    let sackForAck = client.HandlePacket(ReadOnlySpan(ackPkt)).Value
    ignore (server.HandlePacket(ReadOnlySpan(sackForAck)))
    let _ = drainEvents client
    let _ = drainEvents server

    // 64KB binary payload
    let payload = Array.init 65536 (fun i -> byte ((i * 31 + 7) &&& 0xFF))
    let packets = client.SendBinaryPackets sid payload
    Assert.True(packets.Length > 50, $"Expected > 50 MTU fragments, got {packets.Length}")
    Assert.True(client.BufferedAmount(sid) = 65536UL)

    // Verify B and E flags on fragments
    let firstParsed = SctpPacket.parse(ReadOnlySpan(packets.[0])).Value
    match firstParsed.Chunks with
    | [ Data(_, _, _, _, d, false, true, false) ] -> Assert.Equal(1200, d.Length)
    | other -> failwithf "Unexpected first chunk: %A" other

    let lastParsed = SctpPacket.parse(ReadOnlySpan(packets.[packets.Length - 1])).Value
    match lastParsed.Chunks with
    | [ Data(_, _, _, _, _, false, false, true) ] -> ()
    | other -> failwithf "Unexpected last chunk: %A" other

    // Deliver all fragments to server and feed SACKs back to client
    for pkt in packets do
        match server.HandlePacket(ReadOnlySpan(pkt)) with
        | Some sack -> ignore (client.HandlePacket(ReadOnlySpan(sack)))
        | None -> ()

    Assert.Equal(0UL, client.BufferedAmount(sid))
    let serverEvents = drainEvents server
    match serverEvents with
    | [ DataChannelMessage(rxSid, rxData, true) ] ->
        Assert.Equal(sid, rxSid)
        Assert.Equal<byte array>(payload, rxData)
    | other -> failwithf "Expected single reassembled 64KB message, got %A" other

[<Fact>]
let ``SCTP packet loss triggers SACK gap blocks, RTO retransmission, and cwnd adjustment`` () =
    let client, server = establishPair ()
    let sid, dcepOpen = client.CreateDataChannel "reliable" "" true
    let s1 = server.HandlePacket(ReadOnlySpan(dcepOpen)).Value
    ignore (client.HandlePacket(ReadOnlySpan(s1)))
    let _ = drainEvents client
    let _ = drainEvents server

    // 4800 bytes = 4 MTU fragments
    let payload = Array.init 4800 (fun i -> byte (i &&& 0xFF))
    let pkts = client.SendBinaryPackets sid payload
    Assert.Equal(4, pkts.Length)
    let initialCwnd = client.Cwnd

    // Drop packet index 1 (second fragment); deliver 0, 2, 3
    for idx in [ 0; 2; 3 ] do
        match server.HandlePacket(ReadOnlySpan(pkts.[idx])) with
        | Some sack -> ignore (client.HandlePacket(ReadOnlySpan(sack)))
        | None -> ()

    // Message must NOT be delivered yet because fragment 1 is missing
    Assert.Empty(drainEvents server)
    Assert.True(client.BufferedAmount(sid) > 0UL)

    // Advance simulated clock past RTO (1000ms) -> client retransmits missing fragment
    let retx = client.Tick(1200L)
    Assert.NotEmpty(retx)
    // RFC 4960: RTO shrinks cwnd to 1*MTU
    Assert.Equal(1200, client.Cwnd)
    Assert.True(client.Ssthresh >= 4 * 1200)

    // Deliver retransmitted packet(s) to server -> full message now reassembles
    for pkt in retx do
        match server.HandlePacket(ReadOnlySpan(pkt)) with
        | Some sack -> ignore (client.HandlePacket(ReadOnlySpan(sack)))
        | None -> ()

    Assert.Equal(0UL, client.BufferedAmount(sid))
    Assert.True(client.Cwnd > 1200, $"Expected cwnd to grow from 1200 after SACK, got {client.Cwnd}")
    Assert.True(initialCwnd >= 4800)

    match drainEvents server with
    | [ DataChannelMessage(rxSid, rxData, true) ] ->
        Assert.Equal(sid, rxSid)
        Assert.Equal<byte array>(payload, rxData)
    | other -> failwithf "Expected reassembled message after RTO recovery, got %A" other

[<Fact>]
let ``PR-SCTP maxRetransmits=0 emits FORWARD-TSN and receiver advances past lost packet`` () =
    let client, server = establishPair ()
    let opts = {
        DataChannelOptions.Default with
            Ordered = true
            MaxRetransmits = Some 0us
    }
    let sid, dcepOpenOpt = client.CreateDataChannelWithOptions("unreliable", opts)
    let s1 = server.HandlePacket(ReadOnlySpan(dcepOpenOpt.Value)).Value
    ignore (client.HandlePacket(ReadOnlySpan(s1)))
    let ack = server.SendDcep sid [| DcepType.DATA_CHANNEL_ACK |]
    ignore (client.HandlePacket(ReadOnlySpan(ack)))
    let _ = drainEvents client
    let _ = drainEvents server

    // Send msg1 (will be lost) and msg2 (will arrive out of order)
    let msg1Pkt = client.SendString sid "lost-msg"
    let msg2Pkt = client.SendString sid "second-msg"

    // Drop msg1Pkt, deliver msg2Pkt -> buffered on ordered stream waiting for msg1
    match server.HandlePacket(ReadOnlySpan(msg2Pkt)) with
    | Some sack -> ignore (client.HandlePacket(ReadOnlySpan(sack)))
    | None -> ()
    Assert.Empty(drainEvents server)

    // Advance time past RTO: maxRetransmits=0 must NOT retransmit DATA, must emit FORWARD-TSN
    let tickPkts = client.Tick(1200L)
    Assert.Single(tickPkts) |> ignore
    let parsedFwd = SctpPacket.parse(ReadOnlySpan(tickPkts.[0])).Value
    let hasForwardTsn =
        parsedFwd.Chunks |> List.exists (function ForwardTsn _ -> true | _ -> false)
    Assert.True(hasForwardTsn, "Expected FORWARD-TSN chunk")

    // Feed FORWARD-TSN to server -> server advances cumulative TSN & delivers msg2!
    match server.HandlePacket(ReadOnlySpan(tickPkts.[0])) with
    | Some sack -> ignore (client.HandlePacket(ReadOnlySpan(sack)))
    | None -> ()

    match drainEvents server with
    | [ DataChannelMessage(rxSid, rxBytes, false) ] ->
        Assert.Equal(sid, rxSid)
        Assert.Equal("second-msg", Text.Encoding.UTF8.GetString(rxBytes))
    | other -> failwithf "Expected second-msg delivered after FORWARD-TSN, got %A" other

[<Fact>]
let ``Pre-negotiated DataChannel works without DCEP`` () =
    let client, server = establishPair ()
    let opts = {
        DataChannelOptions.Default with
            Negotiated = true
            Id = Some 42us
            Protocol = "custom-proto"
    }
    let sidA, pktA = client.CreateDataChannelWithOptions("pre", opts)
    let sidB, pktB = server.CreateDataChannelWithOptions("pre", opts)
    Assert.Equal(42us, sidA)
    Assert.Equal(42us, sidB)
    Assert.True(pktA.IsNone)
    Assert.True(pktB.IsNone)
    Assert.Equal(DataChannelState.Open, client.Channels.[42us].State)
    Assert.Equal(DataChannelState.Open, server.Channels.[42us].State)

    let _ = drainEvents server
    let pkt = client.SendString 42us "hello-negotiated"
    let sack = server.HandlePacket(ReadOnlySpan(pkt)).Value
    ignore (client.HandlePacket(ReadOnlySpan(sack)))

    match drainEvents server with
    | [ DataChannelMessage(42us, bytes, false) ] ->
        Assert.Equal("hello-negotiated", Text.Encoding.UTF8.GetString(bytes))
    | other -> failwithf "Expected message on negotiated channel 42, got %A" other

[<Fact>]
let ``RE-CONFIG closes individual DataChannel cleanly on both peers`` () =
    let client, server = establishPair ()
    let sid, dcepOpen = client.CreateDataChannel "ephemeral" "" true
    let s1 = server.HandlePacket(ReadOnlySpan(dcepOpen)).Value
    ignore (client.HandlePacket(ReadOnlySpan(s1)))
    let ack = server.SendDcep sid [| DcepType.DATA_CHANNEL_ACK |]
    ignore (client.HandlePacket(ReadOnlySpan(ack)))
    let _ = drainEvents client
    let _ = drainEvents server

    let closePkt = client.CloseDataChannel(sid).Value
    Assert.Equal(DataChannelState.Closing, client.Channels.[sid].State)

    let parsedClose = SctpPacket.parse(ReadOnlySpan(closePkt)).Value
    let hasReConfig = parsedClose.Chunks |> List.exists (function ReConfig _ -> true | _ -> false)
    Assert.True(hasReConfig)

    // Server processes RE-CONFIG -> closes channel & sends RE-CONFIG response + reciprocal reset
    let serverResp = server.HandlePacket(ReadOnlySpan(closePkt)).Value
    Assert.Equal(DataChannelState.Closed, server.Channels.[sid].State)
    Assert.Contains(DataChannelClosed sid, drainEvents server)

    // Client processes server's RE-CONFIG response -> closes channel on client too
    match client.HandlePacket(ReadOnlySpan(serverResp)) with
    | Some finalAck -> ignore (server.HandlePacket(ReadOnlySpan(finalAck)))
    | None -> ()

    Assert.Equal(DataChannelState.Closed, client.Channels.[sid].State)
    Assert.Contains(DataChannelClosed sid, drainEvents client)

[<Fact>]
let ``PR-SCTP maxPacketLifeTime abandons expired packet with FORWARD-TSN`` () =
    let client, server = establishPair ()
    let opts = {
        DataChannelOptions.Default with
            Ordered = true
            MaxPacketLifeTime = Some 100us
    }
    let sid, dcepOpenOpt = client.CreateDataChannelWithOptions("timed", opts)
    let s1 = server.HandlePacket(ReadOnlySpan(dcepOpenOpt.Value)).Value
    ignore (client.HandlePacket(ReadOnlySpan(s1)))
    let _ = drainEvents client
    let _ = drainEvents server

    let _lost = client.SendString sid "expires-soon"
    let pkt2 = client.SendString sid "arrives-after"
    match server.HandlePacket(ReadOnlySpan(pkt2)) with
    | Some sack -> ignore (client.HandlePacket(ReadOnlySpan(sack)))
    | None -> ()
    Assert.Empty(drainEvents server)

    // At 150ms (> maxPacketLifeTime=100ms, even < RTO=1000ms), client emits FORWARD-TSN
    let tickPkts = client.Tick(150L)
    Assert.Single(tickPkts) |> ignore
    let parsed = SctpPacket.parse(ReadOnlySpan(tickPkts.[0])).Value
    Assert.True(parsed.Chunks |> List.exists (function ForwardTsn _ -> true | _ -> false))

    match server.HandlePacket(ReadOnlySpan(tickPkts.[0])) with
    | Some sack -> ignore (client.HandlePacket(ReadOnlySpan(sack)))
    | None -> ()

    match drainEvents server with
    | [ DataChannelMessage(rxSid, bytes, false) ] ->
        Assert.Equal(sid, rxSid)
        Assert.Equal("arrives-after", Text.Encoding.UTF8.GetString(bytes))
    | other -> failwithf "Expected arrives-after after lifetime expiry FORWARD-TSN, got %A" other

[<Fact>]
let ``SCTP 256KB unordered message fragments and reassembles cleanly`` () =
    let client, server = establishPair ()
    let opts = {
        DataChannelOptions.Default with
            Ordered = false
            Negotiated = true
            Id = Some 10us
    }
    let sid, _ = client.CreateDataChannelWithOptions("max256k", opts)
    let _, _ = server.CreateDataChannelWithOptions("max256k", opts)
    let _ = drainEvents client
    let _ = drainEvents server

    let payload = Array.init 262144 (fun i -> byte ((i * 17 + 3) &&& 0xFF))
    let pkts = client.SendBinaryPackets sid payload
    Assert.Equal(219, pkts.Length)

    // Deliver out of order (reverse order!) to test unordered reassembly
    for pkt in List.rev pkts do
        match server.HandlePacket(ReadOnlySpan(pkt)) with
        | Some sack -> ignore (client.HandlePacket(ReadOnlySpan(sack)))
        | None -> ()

    Assert.Equal(0UL, client.BufferedAmount(sid))
    match drainEvents server with
    | [ DataChannelMessage(rxSid, rxData, true) ] ->
        Assert.Equal(sid, rxSid)
        Assert.Equal<byte array>(payload, rxData)
    | other -> failwithf "Expected 256KB reassembled message, got %A" other
