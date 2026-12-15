module Rbt.WebRtc.Tests.DtlsRbtTlsTests

open System
open System.Text
open System.Threading
open System.Threading.Tasks
open System.Collections.Concurrent
open Xunit
open Rbt.WebRtc
open Rbt.WebRtc.Rtp
open Rbt.WebRtc.Dtls
open Rbt.WebRtc.Srtp

[<Fact>]
let ``DTLS ECDSA client-server loopback handshake and SRTP key agreement`` () =
    let serverCert = DtlsCertificate.generateSelfSigned ()
    let clientCert = DtlsCertificate.generateSelfSigned ()

    Assert.StartsWith("sha-256 ", serverCert.Fingerprint)
    Assert.Equal(8 + 32 * 3 - 1, serverCert.Fingerprint.Length)
    Assert.True(DtlsCertificate.verifyRemoteFingerprint serverCert serverCert.Fingerprint)
    Assert.False(DtlsCertificate.verifyRemoteFingerprint serverCert clientCert.Fingerprint)

    let serverSession = DtlsSession.createWithFingerprints serverCert [ clientCert.Fingerprint ]
    let clientSession = DtlsClientSession.createWithFingerprints clientCert [ serverCert.Fingerprint ]

    use cts = new CancellationTokenSource(TimeSpan.FromSeconds 10.0)
    let sendToServer (pkt: byte[]) =
        ThreadPool.QueueUserWorkItem(fun _ -> DtlsSession.handleIncomingPacket serverSession pkt) |> ignore
    let sendToClient (pkt: byte[]) =
        ThreadPool.QueueUserWorkItem(fun _ -> DtlsClientSession.handleIncomingPacket clientSession pkt) |> ignore

    let serverTask = DtlsSession.startServerHandshake serverSession sendToClient cts.Token
    let clientTask = DtlsClientSession.startClientHandshake clientSession sendToServer cts.Token

    let results = Task.WhenAll(serverTask, clientTask).GetAwaiter().GetResult()
    let serverRes, clientRes = results.[0], results.[1]

    match serverRes, clientRes with
    | Ok sKeys, Ok cKeys ->
        Assert.Equal(SrtpProfiles.SRTP_AES128_CM_HMAC_SHA1_80, sKeys.Profile)
        Assert.Equal(sKeys.Profile, cKeys.Profile)
        Assert.Equal<byte[]>(sKeys.ClientWriteKey, cKeys.ClientWriteKey)
        Assert.Equal<byte[]>(sKeys.ServerWriteKey, cKeys.ServerWriteKey)
        Assert.Equal<byte[]>(sKeys.ClientWriteSalt, cKeys.ClientWriteSalt)
        Assert.Equal<byte[]>(sKeys.ServerWriteSalt, cKeys.ServerWriteSalt)
        Assert.Equal(16, sKeys.ClientWriteKey.Length)
        Assert.Equal(14, sKeys.ClientWriteSalt.Length)
        Assert.Equal(DtlsState.Connected, DtlsSession.getState serverSession)
        Assert.Equal(DtlsState.Connected, DtlsClientSession.getState clientSession)

        // Verify SRTP/SRTCP works with the exported keys
        let srtpServer = SrtpContext.create sKeys true
        let srtpClient = SrtpContext.create cKeys false
        let pli = Pli { SenderSsrc = Ssrc.Create 10u; MediaSsrc = Ssrc.Create 20u }
        let buf = Array.zeroCreate<byte> 128
        let len = SrtcpPacket.encrypt srtpServer [ pli ] (buf.AsMemory())
        Assert.True(len > 0)
        match SrtcpPacket.decrypt srtpClient ((buf.[..len - 1]).AsMemory()) with
        | Ok [ Pli p ] -> Assert.Equal(20u, p.MediaSsrc.Value)
        | other -> Assert.Fail($"Expected decrypted PLI, got %A{other}")
    | _ ->
        Assert.Fail($"Handshake failed: server=%A{serverRes} client=%A{clientRes}")

    DtlsClientSession.close clientSession
    DtlsSession.close serverSession

[<Fact>]
let ``DTLS RSA and DtlsSession client role loopback`` () =
    let serverCert = DtlsCertificate.generateSelfSignedRsa ()
    let clientCert = DtlsCertificate.generateSelfSigned ()

    let serverSession = DtlsSession.createWithFingerprints serverCert [ clientCert.Fingerprint ]
    let clientSession = DtlsSession.createWithFingerprints clientCert [ serverCert.Fingerprint ]

    use cts = new CancellationTokenSource(TimeSpan.FromSeconds 10.0)
    let sendToServer (pkt: byte[]) =
        ThreadPool.QueueUserWorkItem(fun _ -> DtlsSession.handleIncomingPacket serverSession pkt) |> ignore
    let sendToClient (pkt: byte[]) =
        ThreadPool.QueueUserWorkItem(fun _ -> DtlsSession.handleIncomingPacket clientSession pkt) |> ignore

    let serverTask = DtlsSession.startHandshake DtlsRole.Server serverSession sendToClient cts.Token
    let clientTask = DtlsSession.startHandshake DtlsRole.Client clientSession sendToServer cts.Token

    let results = Task.WhenAll(serverTask, clientTask).GetAwaiter().GetResult()
    match results.[0], results.[1] with
    | Ok sKeys, Ok cKeys ->
        Assert.Equal<byte[]>(sKeys.ClientWriteKey, cKeys.ClientWriteKey)
        Assert.Equal<byte[]>(sKeys.ServerWriteKey, cKeys.ServerWriteKey)
    | s, c ->
        Assert.Fail($"RSA/ECDSA handshake failed: server=%A{s} client=%A{c}")

    DtlsSession.close clientSession
    DtlsSession.close serverSession

[<Fact>]
let ``DTLS app-data roundtrip over IDtlsTransport`` () =
    let serverCert = DtlsCertificate.generateSelfSigned ()
    let clientCert = DtlsCertificate.generateSelfSigned ()

    let serverSession = DtlsSession.createWithFingerprints serverCert [ clientCert.Fingerprint ]
    let clientSession = DtlsClientSession.createWithFingerprints clientCert [ serverCert.Fingerprint ]

    use cts = new CancellationTokenSource(TimeSpan.FromSeconds 10.0)
    let sendToServer (pkt: byte[]) =
        ThreadPool.QueueUserWorkItem(fun _ -> DtlsSession.handleIncomingPacket serverSession pkt) |> ignore
    let sendToClient (pkt: byte[]) =
        ThreadPool.QueueUserWorkItem(fun _ -> DtlsClientSession.handleIncomingPacket clientSession pkt) |> ignore

    let serverTask = DtlsSession.startServerHandshake serverSession sendToClient cts.Token
    let clientTask = DtlsClientSession.startClientHandshake clientSession sendToServer cts.Token
    let results = Task.WhenAll(serverTask, clientTask).GetAwaiter().GetResult()
    Assert.True(Result.isOk results.[0])
    Assert.True(Result.isOk results.[1])

    let serverDt = serverSession.DtlsTransport.Value
    let clientDt = (DtlsClientSession.getTransport clientSession).Value

    let msg1 = Encoding.UTF8.GetBytes "hello-webrtc-sctp"
    clientDt.Send msg1
    let buf1 = Array.zeroCreate<byte> 256
    let n1 = serverDt.Receive(buf1, 0, buf1.Length, 2000)
    Assert.Equal(msg1.Length, n1)
    Assert.Equal<byte[]>(msg1, buf1.[..n1 - 1])

    let msg2 = Array.init 2048 (fun i -> byte (i % 251))
    serverDt.Send msg2
    let buf2 = Array.zeroCreate<byte> 4096
    let n2 = clientDt.Receive(buf2, 0, buf2.Length, 2000)
    Assert.Equal(msg2.Length, n2)
    Assert.Equal<byte[]>(msg2, buf2.[..n2 - 1])

    clientDt.Close()
    serverDt.Close()

[<Fact>]
let ``DTLS rejects mismatched server and client SDP fingerprints`` () =
    let serverCert = DtlsCertificate.generateSelfSigned ()
    let clientCert = DtlsCertificate.generateSelfSigned ()
    let rogueCert = DtlsCertificate.generateSelfSigned ()

    // Case 1: Client expects rogueCert's fingerprint for server
    let server1 = DtlsSession.createWithFingerprints serverCert [ clientCert.Fingerprint ]
    let client1 = DtlsClientSession.createWithFingerprints clientCert [ rogueCert.Fingerprint ]

    use cts1 = new CancellationTokenSource(TimeSpan.FromSeconds 10.0)
    let s1Task = DtlsSession.startServerHandshake server1 (fun p -> ThreadPool.QueueUserWorkItem(fun _ -> DtlsClientSession.handleIncomingPacket client1 p) |> ignore) cts1.Token
    let c1Task = DtlsClientSession.startClientHandshake client1 (fun p -> ThreadPool.QueueUserWorkItem(fun _ -> DtlsSession.handleIncomingPacket server1 p) |> ignore) cts1.Token
    let res1 = Task.WhenAll(s1Task, c1Task).GetAwaiter().GetResult()

    match res1.[1] with
    | Error (CryptoError _) -> ()
    | other -> Assert.Fail($"Expected client CryptoError on mismatch, got %A{other}")
    match res1.[0] with
    | Error (CryptoError _) -> ()
    | other -> Assert.Fail($"Expected server CryptoError on alert, got %A{other}")

    DtlsClientSession.close client1
    DtlsSession.close server1

    // Case 2: Server expects rogueCert's fingerprint for client
    let server2 = DtlsSession.createWithFingerprints serverCert [ rogueCert.Fingerprint ]
    let client2 = DtlsClientSession.createWithFingerprints clientCert [ serverCert.Fingerprint ]

    use cts2 = new CancellationTokenSource(TimeSpan.FromSeconds 10.0)
    let s2Task = DtlsSession.startServerHandshake server2 (fun p -> ThreadPool.QueueUserWorkItem(fun _ -> DtlsClientSession.handleIncomingPacket client2 p) |> ignore) cts2.Token
    let c2Task = DtlsClientSession.startClientHandshake client2 (fun p -> ThreadPool.QueueUserWorkItem(fun _ -> DtlsSession.handleIncomingPacket server2 p) |> ignore) cts2.Token
    let s2Res = s2Task.GetAwaiter().GetResult()

    match s2Res with
    | Error (CryptoError _) -> ()
    | other -> Assert.Fail($"Expected server CryptoError on client mismatch, got %A{other}")

    cts2.Cancel()
    try c2Task.Wait(500) |> ignore with _ -> ()
    DtlsClientSession.close client2
    DtlsSession.close server2

[<Fact>]
let ``DTLS retransmit timer recovers from dropped initial packet`` () =
    let serverCert = DtlsCertificate.generateSelfSigned ()
    let clientCert = DtlsCertificate.generateSelfSigned ()

    let serverSession = DtlsSession.createWithFingerprints serverCert [ clientCert.Fingerprint ]
    let clientSession = DtlsClientSession.createWithFingerprints clientCert [ serverCert.Fingerprint ]

    use cts = new CancellationTokenSource(TimeSpan.FromSeconds 10.0)
    let mutable dropped = 0
    let sendToServer (pkt: byte[]) =
        if Interlocked.Increment(&dropped) = 1 then () // Drop initial ClientHello
        else ThreadPool.QueueUserWorkItem(fun _ -> DtlsSession.handleIncomingPacket serverSession pkt) |> ignore
    let sendToClient (pkt: byte[]) =
        ThreadPool.QueueUserWorkItem(fun _ -> DtlsClientSession.handleIncomingPacket clientSession pkt) |> ignore

    let serverTask = DtlsSession.startServerHandshake serverSession sendToClient cts.Token
    let clientTask = DtlsClientSession.startClientHandshake clientSession sendToServer cts.Token
    let res = Task.WhenAll(serverTask, clientTask).GetAwaiter().GetResult()

    Assert.True(Result.isOk res.[0], $"Server failed: %A{res.[0]}")
    Assert.True(Result.isOk res.[1], $"Client failed: %A{res.[1]}")

    DtlsClientSession.close clientSession
    DtlsSession.close serverSession
