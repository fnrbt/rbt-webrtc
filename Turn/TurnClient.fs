/// TURN client (RFC 8656) supporting both UDP and TLS-over-TCP (TURNS)
/// allocations, CreatePermission, Refresh, and Send/Data indications.
namespace Rbt.WebRtc.Turn

open System
open System.IO
open System.Net
open System.Net.Security
open System.Net.Sockets
open System.Collections.Concurrent
open System.Threading
open System.Threading.Tasks
open Rbt.WebRtc
open Rbt.WebRtc.Turn.TurnMessage

/// Configuration for a TURN / TURNS server.
type TurnServerConfig = {
    Endpoint: IPEndPoint
    Username: string
    Password: string
    IsTls: bool
}

/// A media/STUN packet that arrived wrapped in a TURN Data indication:
/// the inner payload and the peer it came from (as seen by the TURN server).
type RelayedPacket = { Inner: byte[]; Peer: IPEndPoint }

/// TURN client (RFC 8656). Supports UDP (via caller's `sendUdp`) and TLS (`IsTls = true`).
type TurnClient
    (
        config: TurnServerConfig,
        sendUdp: byte[] -> unit,
        onRelayedPacket: (RelayedPacket -> unit) option,
        ?tlsCertificateValidation: RemoteCertificateValidationCallback
    ) =
    let stateLock = obj ()
    let tlsWriteLock = obj ()
    let cts = new CancellationTokenSource()
    let mutable realm = ""
    let mutable nonce = ""
    let mutable relayed : IPEndPoint option = None
    let mutable refreshTimer : Timer option = None
    let mutable tcpClient : TcpClient option = None
    let mutable sslStream : SslStream option = None
    let mutable disposed = false

    // txid (hex) -> waiter, for correlating responses arriving via the mux/TLS loop.
    let pending = ConcurrentDictionary<string, TaskCompletionSource<Msg>>()
    // peer endpoints we've seen relayed traffic from -> outbound to them is wrapped.
    let relayPeers = ConcurrentDictionary<string, IPEndPoint>()
    // peer IPs we've asked the TURN server to permit (for Refresh re-permitting).
    let permittedIps = ConcurrentDictionary<string, IPAddress>()

    let txKey (tx: byte[]) = Convert.ToHexString tx

    let creds () =
        let r, n = lock stateLock (fun () -> realm, nonce)
        if r = "" then None else Some (longTermKey config.Username r config.Password, r, n)

    let errCodeOf (m: Msg) = m |> tryFind (function ErrorCode (c, _) -> Some c | _ -> None)

    let sendRaw (bytes: byte[]) =
        if config.IsTls then
            lock tlsWriteLock (fun () ->
                match sslStream with
                | Some s ->
                    s.Write(bytes, 0, bytes.Length)
                    s.Flush()
                | None -> invalidOp "TURNS TLS stream is not connected")
        else
            sendUdp bytes

    let readExactAsync (stream: Stream) (buf: byte[]) (offset: int) (count: int) (ct: CancellationToken) : Task<bool> = task {
        let mutable total = 0
        let mutable eof = false
        while total < count && not eof && not ct.IsCancellationRequested do
            let! n = stream.ReadAsync(buf, offset + total, count - total, ct)
            if n = 0 then eof <- true
            else total <- total + n
        return total = count
    }

    let handleParsedMsg (msg: Msg) : RelayedPacket option =
        let key = txKey msg.TransactionId
        match pending.TryGetValue(key) with
        | true, tcs ->
            tcs.TrySetResult msg |> ignore
            None
        | _ ->
            if msg.Type = DataIndication then
                let peer = msg |> tryFind (function XorPeerAddress ep -> Some ep | _ -> None)
                let payload = msg |> tryFind (function Data d -> Some d | _ -> None)
                match peer, payload with
                | Some ep, Some d ->
                    relayPeers.[ep.ToString()] <- ep
                    Some { Inner = d; Peer = ep }
                | _ -> None
            else
                WebRtcLog.debugf "[TurnClient] <- 0x%04x txid=%s (uncorrelated)" msg.Type key
                None

    let startTlsLoop (stream: SslStream) =
        Task.Run(Func<Task>(fun () -> task {
            let hdr = Array.zeroCreate<byte> 20
            try
                while not cts.IsCancellationRequested && not disposed do
                    let! okHdr = readExactAsync stream hdr 0 20 cts.Token
                    if not okHdr then
                        cts.Cancel()
                    else
                        let msgLen = (int hdr.[2] <<< 8) ||| int hdr.[3]
                        let pkt = Array.zeroCreate<byte> (20 + msgLen)
                        Buffer.BlockCopy(hdr, 0, pkt, 0, 20)
                        let! okBody =
                            if msgLen = 0 then Task.FromResult true
                            else readExactAsync stream pkt 20 msgLen cts.Token
                        if not okBody then
                            cts.Cancel()
                        else
                            match parse pkt with
                            | Some msg ->
                                match handleParsedMsg msg, onRelayedPacket with
                                | Some rel, Some cb -> cb rel
                                | _ -> ()
                            | None -> ()
            with
            | :? OperationCanceledException -> ()
            | ex -> WebRtcLog.debugf "[TurnClient] TLS receive loop ended: %s" ex.Message
        }), cts.Token) |> ignore

    let connectTls () : Async<bool> = async {
        try
            let tcp = new TcpClient(config.Endpoint.AddressFamily)
            do! tcp.ConnectAsync(config.Endpoint.Address, config.Endpoint.Port, cts.Token).AsTask() |> Async.AwaitTask
            let cb = defaultArg tlsCertificateValidation null
            let ssl = new SslStream(tcp.GetStream(), false, cb)
            do! ssl.AuthenticateAsClientAsync(config.Endpoint.Address.ToString()) |> Async.AwaitTask
            lock stateLock (fun () ->
                tcpClient <- Some tcp
                sslStream <- Some ssl)
            startTlsLoop ssl
            return true
        with ex ->
            WebRtcLog.debugf "[TurnClient] TLS connect failed to %A: %s" config.Endpoint ex.Message
            return false
    }

    /// Send a request and await its response. `buildMsg` is invoked for
    /// every (re)transmission so it picks up a refreshed nonce. On loss it
    /// retransmits; on a 438/401 it refreshes NONCE/REALM from the reply
    /// and rebuilds. Returns the final response, or None if nothing came.
    let request (buildMsg: unit -> Msg) (withCreds: bool) : Async<Msg option> = async {
        let mutable result : Msg option = None
        let mutable attempt = 0
        let mutable reauthed = false
        let maxAttempts = if config.IsTls then 2 else 5
        while result.IsNone && attempt < maxAttempts && not cts.IsCancellationRequested && not disposed do
            attempt <- attempt + 1
            let msg = buildMsg ()
            let key = txKey msg.TransactionId
            let tcs = TaskCompletionSource<Msg>(TaskCreationOptions.RunContinuationsAsynchronously)
            pending.[key] <- tcs
            let credKey = if withCreds then creds () |> Option.map (fun (k, _, _) -> k) else None
            let bytes = serialize msg credKey
            try sendRaw bytes with _ -> ()
            let! _ = Async.AwaitTask(Task.WhenAny(tcs.Task, Task.Delay(800, cts.Token)))
            pending.TryRemove(key) |> ignore
            if tcs.Task.IsCompletedSuccessfully then
                let resp = tcs.Task.Result
                match errCodeOf resp with
                | Some code when withCreds && (code = 438 || code = 401) && not reauthed ->
                    reauthed <- true
                    let nnc = resp |> tryFind (function Nonce n -> Some n | _ -> None)
                    let rlm = resp |> tryFind (function Realm r -> Some r | _ -> None)
                    match nnc with
                    | Some n ->
                        lock stateLock (fun () ->
                            nonce <- n
                            match rlm with Some r -> realm <- r | None -> ())
                        WebRtcLog.debugf "[TurnClient] got %d, refreshed nonce, retrying" code
                    | None -> result <- Some resp
                | _ -> result <- Some resp
        return result
    }

    let createPermissionsAsync (addrs: IPAddress list) : Async<bool> = async {
        match creds (), addrs with
        | Some _, (_ :: _) ->
            for a in addrs do permittedIps.[a.ToString()] <- a
            let build () =
                let _, r, n = creds () |> Option.get
                { Type = CreatePermissionRequest
                  TransactionId = newTransactionId ()
                  Attrs = (addrs |> List.map (fun a -> XorPeerAddress (IPEndPoint(a, 0))))
                          @ [ Username config.Username; Realm r; Nonce n ] }
            let! resp = request build true
            match resp with
            | Some m when m.Type = CreatePermissionSuccess -> return true
            | Some m ->
                WebRtcLog.debugf "[TurnClient] CreatePermission failed: type=0x%04x err=%A" m.Type (errCodeOf m)
                return false
            | None ->
                WebRtcLog.debugf "[TurnClient] CreatePermission: no response"
                return false
        | _ -> return false
    }

    /// One Allocate, with the long-term-credential auth dance.
    let allocate () : Async<bool> = async {
        let! r1 = request (fun () ->
            { Type = AllocateRequest
              TransactionId = newTransactionId ()
              Attrs = [ RequestedTransportUdp; Lifetime 3600u; Software "redbat-webrtc" ] }) false
        match r1 with
        | None ->
            WebRtcLog.debugf "[TurnClient] Allocate: no response from TURN server %A" config.Endpoint
            return false
        | Some m1 when m1.Type = AllocateSuccess ->
            match m1 |> tryFind (function XorRelayedAddress ep -> Some ep | _ -> None) with
            | Some ep ->
                lock stateLock (fun () -> relayed <- Some ep)
                WebRtcLog.debugf "[TurnClient] allocation OK (no auth) -- relayed address %A" ep
                return true
            | None -> return false
        | Some m1 when m1.Type = AllocateError ->
            let rlm = m1 |> tryFind (function Realm r -> Some r | _ -> None)
            let nnc = m1 |> tryFind (function Nonce n -> Some n | _ -> None)
            match rlm, nnc with
            | Some r, Some n ->
                lock stateLock (fun () -> realm <- r; nonce <- n)
                let! r2 = request (fun () ->
                    let _, r', n' = creds () |> Option.get
                    { Type = AllocateRequest
                      TransactionId = newTransactionId ()
                      Attrs = [ RequestedTransportUdp; Lifetime 3600u
                                Username config.Username; Realm r'; Nonce n' ] }) true
                match r2 with
                | Some m2 when m2.Type = AllocateSuccess ->
                    match m2 |> tryFind (function XorRelayedAddress ep -> Some ep | _ -> None) with
                    | Some ep ->
                        lock stateLock (fun () -> relayed <- Some ep)
                        WebRtcLog.debugf "[TurnClient] allocation OK -- relayed address %A" ep
                        return true
                    | None ->
                        WebRtcLog.debugf "[TurnClient] Allocate success but no XOR-RELAYED-ADDRESS"
                        return false
                | Some m2 ->
                    WebRtcLog.debugf "[TurnClient] Allocate (authenticated) failed: type=0x%04x err=%A" m2.Type (errCodeOf m2)
                    return false
                | None ->
                    WebRtcLog.debugf "[TurnClient] Allocate (authenticated): no response"
                    return false
            | _ ->
                WebRtcLog.debugf "[TurnClient] Allocate 401 missing REALM/NONCE"
                return false
        | Some m1 ->
            WebRtcLog.debugf "[TurnClient] unexpected Allocate response type 0x%04x" m1.Type
            return false
    }

    let refresh () =
        match creds () with
        | Some _ ->
            Async.Start(async {
                let! resp = request (fun () ->
                    let _, r, n = creds () |> Option.get
                    { Type = RefreshRequest
                      TransactionId = newTransactionId ()
                      Attrs = [ Lifetime 3600u; Username config.Username; Realm r; Nonce n ] }) true
                match resp with
                | Some m when m.Type = RefreshSuccess -> ()
                | Some m -> WebRtcLog.debugf "[TurnClient] Refresh failed: type=0x%04x" m.Type
                | None -> WebRtcLog.debugf "[TurnClient] Refresh: no response"
                let ips = permittedIps.Values |> Seq.toList
                if not (List.isEmpty ips) then
                    let! _ = createPermissionsAsync ips
                    ()
            }, cts.Token)
        | None -> ()

    new(turnServer: IPEndPoint, username: string, password: string, send: byte[] -> unit) =
        new TurnClient(
            { Endpoint = turnServer; Username = username; Password = password; IsTls = false },
            send,
            None
        )

    new(config: TurnServerConfig, sendUdp: byte[] -> unit, onRelayed: RelayedPacket -> unit) =
        new TurnClient(config, sendUdp, Some onRelayed)

    /// Allocate the relay (connecting TLS first if `IsTls = true`), then keep it alive.
    member _.Start() : Async<bool> = async {
        let! connected =
            if config.IsTls then connectTls ()
            else async { return true }
        if not connected then return false
        else
            let! ok = allocate ()
            if ok then
                let t = new Timer((fun _ -> refresh ()), null, TimeSpan.FromMinutes 2.0, TimeSpan.FromMinutes 2.0)
                lock stateLock (fun () -> refreshTimer <- Some t)
            return ok
    }

    /// The TURN server config / endpoint.
    member _.Config = config
    member _.TurnServer = config.Endpoint

    /// The relayed transport address to advertise as an ICE `relay` candidate.
    member _.RelayedAddress = lock stateLock (fun () -> relayed)

    /// Install TURN permissions for the given peer IPs asynchronously.
    member _.PermitPeersAsync(addrs: IPAddress list) : Async<bool> = createPermissionsAsync addrs

    /// Install TURN permissions for the given peer IPs (fire-and-forget).
    member _.PermitPeers(addrs: IPAddress list) =
        Async.Start(createPermissionsAsync addrs |> Async.Ignore, cts.Token)

    /// True if outbound to this endpoint must go through the relay.
    member _.IsRelayPeer(ep: IPEndPoint) = relayPeers.ContainsKey(ep.ToString())

    /// Record a peer endpoint as reachable via this relay.
    member _.MarkRelayPeer(ep: IPEndPoint) = relayPeers.[ep.ToString()] <- ep

    /// Wrap an outbound packet for a relay peer as a TURN Send indication.
    member _.Wrap(peer: IPEndPoint, data: byte[]) : byte[] =
        serialize
            { Type = SendIndication
              TransactionId = newTransactionId ()
              Attrs = [ XorPeerAddress peer; Data data ] }
            None

    /// Wrap and send an outbound packet to `peer` through this TURN allocation.
    member this.SendToPeer(peer: IPEndPoint, data: byte[]) =
        let pkt = this.Wrap(peer, data)
        try sendRaw pkt with _ -> ()

    /// Process a packet received from the TURN server. Returns the inner
    /// media packet + originating peer when it's a Data indication;
    /// otherwise correlates a pending request response and returns None.
    member _.HandleFromTurn(data: byte[]) : RelayedPacket option =
        match parse data with
        | None ->
            WebRtcLog.debugf "[TurnClient] <- unparseable packet (%d bytes)" data.Length
            None
        | Some msg -> handleParsedMsg msg

    member _.Dispose() =
        if not disposed then
            disposed <- true
            cts.Cancel()
            for kv in pending do
                kv.Value.TrySetCanceled() |> ignore
            pending.Clear()
            lock stateLock (fun () ->
                match refreshTimer with
                | Some t -> t.Dispose(); refreshTimer <- None
                | None -> ()
                match sslStream with
                | Some s -> (try s.Dispose() with _ -> ()); sslStream <- None
                | None -> ()
                match tcpClient with
                | Some c -> (try c.Close(); c.Dispose() with _ -> ()); tcpClient <- None
                | None -> ())
            cts.Dispose()

    interface IDisposable with
        member this.Dispose() = this.Dispose()
