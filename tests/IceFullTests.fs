module Rbt.WebRtc.Tests.IceFullTests

open System
open System.Net
open System.Net.Security
open System.Net.Sockets
open System.Security.Cryptography
open System.Security.Cryptography.X509Certificates
open System.Text
open System.Threading
open System.Threading.Tasks
open System.Collections.Concurrent
open Xunit
open Rbt.WebRtc.Stun
open Rbt.WebRtc.Turn
open Rbt.WebRtc.Turn.TurnMessage
open Rbt.WebRtc.Ice

let private waitUntil (timeoutMs: int) (pred: unit -> bool) =
    let deadline = Environment.TickCount64 + int64 timeoutMs
    while not (pred ()) && Environment.TickCount64 < deadline do
        Thread.Sleep(15)
    pred ()

let private makeLoopbackConfig role tieBreaker =
    { IceAgentConfig.forRole role with
        TieBreaker = tieBreaker
        IncludeLoopback = true
        EnableIPv6 = false
        CheckIntervalMs = 20
        ConsentIntervalMs = 200 }

/// Minimal in-process UDP TURN server for testing Allocate, CreatePermission, and Send/Data indications.
type private MockUdpTurnServer(username: string, password: string) =
    let frontendSock = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp)
    let relaySock = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp)
    let cts = new CancellationTokenSource()
    let realm = "mock-turn.local"
    let nonce = "nonce-123456"
    let permitted = ConcurrentDictionary<string, unit>()
    let mutable clientEndpoint : IPEndPoint option = None
    let mutable createPermissionCount = 0

    do
        frontendSock.Bind(IPEndPoint(IPAddress.Loopback, 0))
        relaySock.Bind(IPEndPoint(IPAddress.Loopback, 0))

        // Frontend loop: TURN client -> server
        Task.Run(Func<Task>(fun () -> task {
            let buf = Array.zeroCreate<byte> 4096
            let anyEp : EndPoint = IPEndPoint(IPAddress.Any, 0)
            while not cts.IsCancellationRequested do
                try
                    let! res = frontendSock.ReceiveFromAsync(buf.AsMemory(), SocketFlags.None, anyEp, cts.Token)
                    let pkt = buf.[..res.ReceivedBytes - 1]
                    let from = res.RemoteEndPoint :?> IPEndPoint
                    match TurnMessage.parse pkt with
                    | Some msg ->
                        match msg.Type with
                        | t when t = AllocateRequest ->
                            let hasUser = msg |> tryFind (function Username _ -> Some true | _ -> None) |> Option.defaultValue false
                            if not hasUser then
                                let err = {
                                    Type = AllocateError
                                    TransactionId = msg.TransactionId
                                    Attrs = [ ErrorCode(401, "Unauthorized"); Realm realm; Nonce nonce ]
                                }
                                let resp = serialize err None
                                frontendSock.SendTo(resp, from) |> ignore
                            else
                                clientEndpoint <- Some from
                                let relayEp = relaySock.LocalEndPoint :?> IPEndPoint
                                let okMsg = {
                                    Type = AllocateSuccess
                                    TransactionId = msg.TransactionId
                                    Attrs = [ XorRelayedAddress relayEp; XorMappedAddress from; Lifetime 600u ]
                                }
                                let key = longTermKey username realm password
                                let resp = serialize okMsg (Some key)
                                frontendSock.SendTo(resp, from) |> ignore
                        | t when t = CreatePermissionRequest ->
                            Interlocked.Increment(&createPermissionCount) |> ignore
                            for attr in msg.Attrs do
                                match attr with
                                | XorPeerAddress ep -> permitted.[ep.Address.ToString()] <- ()
                                | _ -> ()
                            let okMsg = {
                                Type = CreatePermissionSuccess
                                TransactionId = msg.TransactionId
                                Attrs = []
                            }
                            let key = longTermKey username realm password
                            let resp = serialize okMsg (Some key)
                            frontendSock.SendTo(resp, from) |> ignore
                        | t when t = SendIndication ->
                            let peer = msg |> tryFind (function XorPeerAddress ep -> Some ep | _ -> None)
                            let payload = msg |> tryFind (function Data d -> Some d | _ -> None)
                            match peer, payload with
                            | Some p, Some d when permitted.ContainsKey(p.Address.ToString()) ->
                                relaySock.SendTo(d, p) |> ignore
                            | _ -> ()
                        | _ -> ()
                    | None -> ()
                with _ -> ()
        }), cts.Token) |> ignore

        // Relay loop: peer -> TURN relay -> DataIndication to TURN client
        Task.Run(Func<Task>(fun () -> task {
            let buf = Array.zeroCreate<byte> 4096
            let anyEp : EndPoint = IPEndPoint(IPAddress.Any, 0)
            while not cts.IsCancellationRequested do
                try
                    let! res = relaySock.ReceiveFromAsync(buf.AsMemory(), SocketFlags.None, anyEp, cts.Token)
                    let pkt = buf.[..res.ReceivedBytes - 1]
                    let from = res.RemoteEndPoint :?> IPEndPoint
                    match clientEndpoint with
                    | Some cep when permitted.ContainsKey(from.Address.ToString()) ->
                        let ind = {
                            Type = DataIndication
                            TransactionId = newTransactionId ()
                            Attrs = [ XorPeerAddress from; Data pkt ]
                        }
                        let bytes = serialize ind None
                        frontendSock.SendTo(bytes, cep) |> ignore
                    | _ -> ()
                with _ -> ()
        }), cts.Token) |> ignore

    member _.FrontendEndpoint = frontendSock.LocalEndPoint :?> IPEndPoint
    member _.RelayEndpoint = relaySock.LocalEndPoint :?> IPEndPoint
    member _.CreatePermissionCount = createPermissionCount

    interface IDisposable with
        member _.Dispose() =
            cts.Cancel()
            try frontendSock.Close(); frontendSock.Dispose() with _ -> ()
            try relaySock.Close(); relaySock.Dispose() with _ -> ()
            cts.Dispose()

[<Fact>]
let ``Full ICE candidate SDP parsing skips mDNS .local and supports IPv4 and IPv6`` () =
    let mdns = "a=candidate:1 1 udp 2122260223 3d2a1b4c-0000-4000-8000-123456789abc.local 54321 typ host"
    Assert.True(Option.isNone (IceCandidate.tryParseSdp mdns))

    let v4 = "a=candidate:h4-1 1 udp 2130706431 192.0.2.10 5000 typ host"
    match IceCandidate.tryParseSdp v4 with
    | Some c ->
        Assert.Equal("host", c.Type)
        Assert.Equal(IPAddress.Parse("192.0.2.10"), c.Address)
        Assert.Equal(5000, c.Port)
    | None -> Assert.Fail("Failed to parse IPv4 candidate")

    let v6 = "candidate:h6-1 1 udp 2130706430 2001:db8::1 5001 typ srflx raddr ::1 rport 5002"
    match IceCandidate.tryParseSdp v6 with
    | Some c ->
        Assert.Equal("srflx", c.Type)
        Assert.Equal(IPAddress.Parse("2001:db8::1"), c.Address)
        Assert.Equal(5001, c.Port)
        Assert.Equal(Some (IPAddress.Parse("::1")), c.RelatedAddress)
        Assert.Equal(Some 5002, c.RelatedPort)
    | None -> Assert.Fail("Failed to parse IPv6 candidate")

    // Verify RFC 8445 pair priority symmetry between Controlling and Controlled
    let pA = IceCandidate.computePriority 126 65535 1
    let pB = IceCandidate.computePriority 100 65535 1
    let pairControlling = IceCandidate.computePairPriority Controlling pA pB
    let pairControlled = IceCandidate.computePairPriority Controlled pB pA
    Assert.Equal(pairControlling, pairControlled)

[<Fact>]
let ``Full ICE loopback controlling and controlled with nomination and data exchange`` () =
    use agentA = new IceAgent(makeLoopbackConfig Controlling None)
    use agentB = new IceAgent(makeLoopbackConfig Controlled None)

    let recvA = ConcurrentQueue<byte[]>()
    let recvB = ConcurrentQueue<byte[]>()
    agentA.OnDataReceived.Add(fun (d, _) -> recvA.Enqueue d)
    agentB.OnDataReceived.Add(fun (d, _) -> recvB.Enqueue d)

    agentA.GatherCandidates()
    agentB.GatherCandidates()

    Assert.NotEmpty(agentA.LocalCandidates)
    Assert.NotEmpty(agentB.LocalCandidates)

    agentA.SetRemoteCredentials agentB.LocalUfrag agentB.LocalPwd
    agentB.SetRemoteCredentials agentA.LocalUfrag agentA.LocalPwd

    for c in agentB.LocalCandidates do agentA.AddRemoteCandidate c
    for c in agentA.LocalCandidates do agentB.AddRemoteCandidate c

    let connected = waitUntil 5000 (fun () -> agentA.State = IceState.Connected && agentB.State = IceState.Connected)
    Assert.True(connected, $"Expected both Connected: A={agentA.State} B={agentB.State}")

    Assert.True(agentA.NominatedPair.IsSome)
    Assert.True(agentB.NominatedPair.IsSome)
    Assert.True(agentA.NominatedPair.Value.Nominated)
    Assert.True(agentB.NominatedPair.Value.Nominated)
    Assert.Equal(CandidatePairState.Succeeded, agentA.NominatedPair.Value.State)
    Assert.Equal(CandidatePairState.Succeeded, agentB.NominatedPair.Value.State)

    // Bidirectional data send/recv
    let msgA = Encoding.UTF8.GetBytes "ping-from-controlling"
    let msgB = Encoding.UTF8.GetBytes "pong-from-controlled"
    agentA.SendData msgA
    agentB.SendData msgB

    Assert.True(waitUntil 2000 (fun () -> not recvB.IsEmpty && not recvA.IsEmpty))
    let _, gotB = recvB.TryDequeue()
    let _, gotA = recvA.TryDequeue()
    Assert.Equal<byte[]>(msgA, gotB)
    Assert.Equal<byte[]>(msgB, gotA)

    // Consent check keeps connection healthy
    agentA.SendConsentCheck()
    Thread.Sleep(50)
    Assert.Equal(IceState.Connected, agentA.State)

[<Fact>]
let ``Full ICE trickle candidate arrival during checking and while connected`` () =
    use agentA = new IceAgent(makeLoopbackConfig Controlling None)
    use agentB = new IceAgent(makeLoopbackConfig Controlled None)

    let recvB = ConcurrentQueue<byte[]>()
    agentB.OnDataReceived.Add(fun (d, _) -> recvB.Enqueue d)

    agentA.GatherCandidates()
    agentB.GatherCandidates()

    agentA.SetRemoteCredentials agentB.LocalUfrag agentB.LocalPwd
    agentB.SetRemoteCredentials agentA.LocalUfrag agentA.LocalPwd

    // Start in Checking with an mDNS .local candidate (must be skipped safely) and an unreachable candidate
    Assert.False(agentA.AddRemoteCandidateFromSdp "a=candidate:mdns 1 udp 2122260223 fake-host.local 9999 typ host")
    Assert.Equal(IceState.Checking, agentA.State)
    Assert.Empty(agentA.CandidatePairs)

    // Trickle real candidates dynamically while checking
    for c in agentB.LocalCandidates do
        Assert.True(agentA.AddRemoteCandidateFromSdp (IceCandidate.toSdpString c))
    for c in agentA.LocalCandidates do
        agentB.AddRemoteCandidate c

    Assert.True(waitUntil 5000 (fun () -> agentA.State = IceState.Connected && agentB.State = IceState.Connected))

    // Trickle an extra remote candidate AFTER already Connected -> checklist grows dynamically
    let beforeCount = agentA.CandidatePairs.Length
    let extraCand = {
        Foundation = "extra"
        Component = 1
        Transport = "udp"
        Priority = IceCandidate.computePriority 100 1000 1
        Address = IPAddress.Loopback
        Port = 65432
        Type = "srflx"
        RelatedAddress = None
        RelatedPort = None
    }
    agentA.AddRemoteCandidate extraCand
    Assert.True(agentA.CandidatePairs.Length > beforeCount)
    Assert.Equal(IceState.Connected, agentA.State)

    let payload = Encoding.UTF8.GetBytes "trickle-ok"
    agentA.SendData payload
    Assert.True(waitUntil 2000 (fun () -> not recvB.IsEmpty))
    let _, got = recvB.TryDequeue()
    Assert.Equal<byte[]>(payload, got)

[<Fact>]
let ``Full ICE role conflict resolution via 487 and tie-breaker`` () =
    // Both agents start as Controlling -> higher tie-breaker wins, lower flips to Controlled
    use agentA = new IceAgent(makeLoopbackConfig Controlling (Some 9000UL))
    use agentB = new IceAgent(makeLoopbackConfig Controlling (Some 1000UL))

    let recvA = ConcurrentQueue<byte[]>()
    let recvB = ConcurrentQueue<byte[]>()
    agentA.OnDataReceived.Add(fun (d, _) -> recvA.Enqueue d)
    agentB.OnDataReceived.Add(fun (d, _) -> recvB.Enqueue d)

    agentA.GatherCandidates()
    agentB.GatherCandidates()

    agentA.SetRemoteCredentials agentB.LocalUfrag agentB.LocalPwd
    agentB.SetRemoteCredentials agentA.LocalUfrag agentA.LocalPwd

    for c in agentB.LocalCandidates do agentA.AddRemoteCandidate c
    for c in agentA.LocalCandidates do agentB.AddRemoteCandidate c

    Assert.True(waitUntil 5000 (fun () -> agentA.State = IceState.Connected && agentB.State = IceState.Connected))
    Assert.Equal(Controlling, agentA.Role)
    Assert.Equal(Controlled, agentB.Role)

    let msg = Encoding.UTF8.GetBytes "after-role-conflict"
    agentA.SendData msg
    Assert.True(waitUntil 2000 (fun () -> not recvB.IsEmpty))
    let _, got = recvB.TryDequeue()
    Assert.Equal<byte[]>(msg, got)

[<Fact>]
let ``Full ICE restart rotates ufrag and pwd, clears pairs, re-gathers and reconnects`` () =
    use agentA = new IceAgent(makeLoopbackConfig Controlling None)
    use agentB = new IceAgent(makeLoopbackConfig Controlled None)

    let recvB = ConcurrentQueue<byte[]>()
    agentB.OnDataReceived.Add(fun (d, _) -> recvB.Enqueue d)

    agentA.GatherCandidates()
    agentB.GatherCandidates()
    agentA.SetRemoteCredentials agentB.LocalUfrag agentB.LocalPwd
    agentB.SetRemoteCredentials agentA.LocalUfrag agentA.LocalPwd
    for c in agentB.LocalCandidates do agentA.AddRemoteCandidate c
    for c in agentA.LocalCandidates do agentB.AddRemoteCandidate c

    Assert.True(waitUntil 5000 (fun () -> agentA.State = IceState.Connected && agentB.State = IceState.Connected))

    let oldUfragA, oldPwdA = agentA.LocalUfrag, agentA.LocalPwd
    let oldUfragB, oldPwdB = agentB.LocalUfrag, agentB.LocalPwd

    agentA.RestartIce()
    agentB.RestartIce()

    Assert.NotEqual<string>(oldUfragA, agentA.LocalUfrag)
    Assert.NotEqual<string>(oldPwdA, agentA.LocalPwd)
    Assert.NotEqual<string>(oldUfragB, agentB.LocalUfrag)
    Assert.NotEqual<string>(oldPwdB, agentB.LocalPwd)
    Assert.True(agentA.NominatedPair.IsNone)
    Assert.Empty(agentA.CandidatePairs)

    agentA.SetRemoteCredentials agentB.LocalUfrag agentB.LocalPwd
    agentB.SetRemoteCredentials agentA.LocalUfrag agentA.LocalPwd
    for c in agentB.LocalCandidates do agentA.AddRemoteCandidate c
    for c in agentA.LocalCandidates do agentB.AddRemoteCandidate c

    Assert.True(waitUntil 5000 (fun () -> agentA.State = IceState.Connected && agentB.State = IceState.Connected))

    let msg = Encoding.UTF8.GetBytes "post-ice-restart"
    agentA.SendData msg
    Assert.True(waitUntil 2000 (fun () -> not recvB.IsEmpty))
    let _, got = recvB.TryDequeue()
    Assert.Equal<byte[]>(msg, got)

[<Fact>]
let ``Full ICE TURN client allocates relay candidate, creates permission, and relays checks and data`` () =
    use turn = new MockUdpTurnServer("turnuser", "turnpass")
    let turnCfg = {
        Endpoint = turn.FrontendEndpoint
        Username = "turnuser"
        Password = "turnpass"
        IsTls = false
    }

    let cfgA = {
        makeLoopbackConfig Controlling None with
            TurnServers = [ turnCfg ]
    }
    use agentA = new IceAgent(cfgA)
    use agentB = new IceAgent(makeLoopbackConfig Controlled None)

    let recvA = ConcurrentQueue<byte[]>()
    let recvB = ConcurrentQueue<byte[]>()
    agentA.OnDataReceived.Add(fun (d, _) -> recvA.Enqueue d)
    agentB.OnDataReceived.Add(fun (d, _) -> recvB.Enqueue d)

    agentA.GatherCandidates()
    agentB.GatherCandidates()

    let relayCands = agentA.LocalCandidates |> List.filter (fun c -> c.Type = "relay")
    Assert.NotEmpty(relayCands)
    Assert.Equal(turn.RelayEndpoint.Port, relayCands.Head.Port)

    agentA.SetRemoteCredentials agentB.LocalUfrag agentB.LocalPwd
    agentB.SetRemoteCredentials agentA.LocalUfrag agentA.LocalPwd

    // Give agentB ONLY agentA's relay candidate so traffic must traverse the TURN server!
    agentB.AddRemoteCandidate relayCands.Head
    for c in agentB.LocalCandidates do agentA.AddRemoteCandidate c

    Assert.True(waitUntil 5000 (fun () -> turn.CreatePermissionCount >= 1))
    Assert.True(waitUntil 5000 (fun () -> agentA.State = IceState.Connected && agentB.State = IceState.Connected))

    // Note: if direct host->host pair succeeded on A while B only knew relay, wait:
    // B only had A's relay candidate, so B's nominated remote is A's relay!
    // Sending from B -> A MUST traverse TURN relay -> DataIndication -> A!
    let msgFromB = Encoding.UTF8.GetBytes "via-turn-relay"
    agentB.SendData msgFromB
    Assert.True(waitUntil 2000 (fun () -> not recvA.IsEmpty))
    let _, gotA = recvA.TryDequeue()
    Assert.Equal<byte[]>(msgFromB, gotA)

[<Fact>]
let ``TurnClient TLS (TURNS) allocates and relays DataIndication`` () =
    use ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256)
    let req = CertificateRequest("CN=127.0.0.1", ecdsa, HashAlgorithmName.SHA256)
    use cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1.0), DateTimeOffset.UtcNow.AddDays(1.0))

    let listener = new TcpListener(IPAddress.Loopback, 0)
    listener.Start()
    let ep = listener.LocalEndpoint :?> IPEndPoint
    use cts = new CancellationTokenSource(TimeSpan.FromSeconds 10.0)
    let relayEp = IPEndPoint(IPAddress.Parse("203.0.113.5"), 44444)
    let peerEp = IPEndPoint(IPAddress.Parse("198.51.100.2"), 55555)
    let receivedOnServer = TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously)

    let serverTask = Task.Run(Func<Task>(fun () -> task {
        use! client = listener.AcceptTcpClientAsync(cts.Token)
        use ssl = new SslStream(client.GetStream(), false)
        do! ssl.AuthenticateAsServerAsync(cert)
        let hdr = Array.zeroCreate<byte> 20
        let readExact (count: int) = task {
            let b = Array.zeroCreate<byte> count
            let mutable off = 0
            while off < count do
                let! n = ssl.ReadAsync(b, off, count - off, cts.Token)
                if n = 0 then failwith "EOF"
                off <- off + n
            return b
        }
        while not cts.IsCancellationRequested do
            let! h = readExact 20
            let len = (int h.[2] <<< 8) ||| int h.[3]
            let! body = if len > 0 then readExact len else Task.FromResult [||]
            let full = Array.append h body
            match TurnMessage.parse full with
            | Some msg when msg.Type = AllocateRequest ->
                let ok = serialize { Type = AllocateSuccess; TransactionId = msg.TransactionId; Attrs = [ XorRelayedAddress relayEp ] } None
                do! ssl.WriteAsync(ok, 0, ok.Length, cts.Token)
                do! ssl.FlushAsync(cts.Token)
                // Also push a DataIndication to client
                let ind = serialize { Type = DataIndication; TransactionId = newTransactionId (); Attrs = [ XorPeerAddress peerEp; Data (Encoding.UTF8.GetBytes "turns-down") ] } None
                do! ssl.WriteAsync(ind, 0, ind.Length, cts.Token)
                do! ssl.FlushAsync(cts.Token)
            | Some msg when msg.Type = SendIndication ->
                match msg |> tryFind (function Data d -> Some d | _ -> None) with
                | Some d -> receivedOnServer.TrySetResult(d) |> ignore
                | None -> ()
            | _ -> ()
    }), cts.Token)

    let relayedQueue = ConcurrentQueue<RelayedPacket>()
    let cfg = { Endpoint = ep; Username = "u"; Password = "p"; IsTls = true }
    let cb = RemoteCertificateValidationCallback(fun _ _ _ _ -> true)
    use tc = new TurnClient(cfg, ignore, Some (fun p -> relayedQueue.Enqueue p), cb)

    let ok = tc.Start() |> Async.RunSynchronously
    Assert.True(ok)
    Assert.Equal(Some relayEp, tc.RelayedAddress)

    Assert.True(waitUntil 2000 (fun () -> not relayedQueue.IsEmpty))
    let _, rel = relayedQueue.TryDequeue()
    Assert.Equal(peerEp, rel.Peer)
    Assert.Equal("turns-down", Encoding.UTF8.GetString rel.Inner)

    let up = Encoding.UTF8.GetBytes "turns-up"
    tc.SendToPeer(peerEp, up)
    let gotServer = receivedOnServer.Task.GetAwaiter().GetResult()
    Assert.Equal<byte[]>(up, gotServer)

    cts.Cancel()
    listener.Stop()
    try serverTask.Wait(500) |> ignore with _ -> ()
