/// TURN client (RFC 8656) for the SFU. Allocates one relay on a TURN
/// server, advertises that relayed address as an ICE `relay` candidate,
/// and wraps/unwraps media for peers that connect through it.
///
/// The SFU is ice-lite and purely reactive, which keeps this small:
///  - one shared Allocate (auth: 401 -> REALM/NONCE -> MESSAGE-INTEGRITY)
///  - CreatePermission for the peer IPs seen in offers / trickled candidates
///  - Send/Data indications for the data plane (unauthenticated)
///  - periodic Refresh to keep the allocation alive
///
/// Authenticated requests transparently recover from 438 (Stale Nonce) /
/// 401 by re-reading the NONCE/REALM the server hands back and retrying —
/// the server-issued nonce expires, so a startup nonce goes stale before
/// the first call otherwise.
namespace Rbt.WebRtc.Turn

open System
open System.Net
open System.Collections.Concurrent
open System.Threading
open System.Threading.Tasks
open Rbt.WebRtc
open Rbt.WebRtc.Turn.TurnMessage

/// A media packet that arrived wrapped in a TURN Data indication: the
/// inner payload and the peer it came from (as seen by the TURN server).
type RelayedPacket = { Inner: byte[]; Peer: IPEndPoint }

/// `send` transmits raw bytes to the TURN server (via the SFU's UDP socket).
type TurnClient(turnServer: IPEndPoint, username: string, password: string, send: byte[] -> unit) =
    let stateLock = obj ()
    let mutable realm = ""
    let mutable nonce = ""
    let mutable relayed : IPEndPoint option = None
    let mutable refreshTimer : Timer option = None

    // txid (hex) -> waiter, for correlating responses arriving via the mux loop.
    let pending = ConcurrentDictionary<string, TaskCompletionSource<Msg>>()
    // peer endpoints we've seen relayed traffic from -> outbound to them is wrapped.
    let relayPeers = ConcurrentDictionary<string, IPEndPoint>()
    // peer IPs we've asked the TURN server to permit (for Refresh re-permitting).
    let permittedIps = ConcurrentDictionary<string, IPAddress>()

    let txKey (tx: byte[]) = Convert.ToHexString tx

    /// (key, realm, nonce) once the auth dance has yielded a realm/nonce.
    let creds () =
        let r, n = lock stateLock (fun () -> realm, nonce)
        if r = "" then None else Some (longTermKey username r password, r, n)

    let errCodeOf (m: Msg) = m |> tryFind (function ErrorCode (c, _) -> Some c | _ -> None)

    /// Send a request and await its response. `buildMsg` is invoked for
    /// every (re)transmission so it picks up a refreshed nonce. On loss it
    /// retransmits; on a 438/401 it refreshes NONCE/REALM from the reply
    /// and rebuilds. Returns the final response, or None if nothing came.
    let request (buildMsg: unit -> Msg) (withCreds: bool) : Async<Msg option> = async {
        let mutable result : Msg option = None
        let mutable attempt = 0
        let mutable reauthed = false
        while result.IsNone && attempt < 5 do
            attempt <- attempt + 1
            let msg = buildMsg ()
            let key = txKey msg.TransactionId
            let tcs = TaskCompletionSource<Msg>()
            pending.[key] <- tcs
            let credKey = if withCreds then creds () |> Option.map (fun (k, _, _) -> k) else None
            let bytes = serialize msg credKey
            let trySend () = try send bytes with _ -> ()
            trySend ()
            let! _ = Async.AwaitTask(Task.WhenAny(tcs.Task, Task.Delay(800)))
            pending.TryRemove(key) |> ignore
            if tcs.Task.IsCompleted then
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

    /// Install TURN permissions for the given peer IPs (best-effort).
    let createPermissions (addrs: IPAddress list) =
        match creds (), addrs with
        | Some _, (_ :: _) ->
            for a in addrs do permittedIps.[a.ToString()] <- a
            let build () =
                let _, r, n = creds () |> Option.get
                { Type = CreatePermissionRequest
                  TransactionId = newTransactionId ()
                  Attrs = (addrs |> List.map (fun a -> XorPeerAddress (IPEndPoint(a, 0))))
                          @ [ Username username; Realm r; Nonce n ] }
            Async.Start(async {
                let! resp = request build true
                match resp with
                | Some m when m.Type = CreatePermissionSuccess -> ()
                | Some m ->
                    WebRtcLog.debugf "[TurnClient] CreatePermission failed: type=0x%04x err=%A" m.Type (errCodeOf m)
                | None -> WebRtcLog.debugf "[TurnClient] CreatePermission: no response"
            })
        | _ -> ()

    /// One Allocate, with the long-term-credential auth dance.
    let allocate () : Async<bool> = async {
        let! r1 = request (fun () ->
            { Type = AllocateRequest
              TransactionId = newTransactionId ()
              Attrs = [ RequestedTransportUdp; Lifetime 3600u; Software "redbat-sfu" ] }) false
        match r1 with
        | None ->
            WebRtcLog.debugf "[TurnClient] Allocate: no response from TURN server %A" turnServer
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
                                Username username; Realm r'; Nonce n' ] }) true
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
                      Attrs = [ Lifetime 3600u; Username username; Realm r; Nonce n ] }) true
                match resp with
                | Some m when m.Type = RefreshSuccess -> ()
                | Some m -> WebRtcLog.debugf "[TurnClient] Refresh failed: type=0x%04x" m.Type
                | None -> WebRtcLog.debugf "[TurnClient] Refresh: no response"
                // Re-assert permissions (they expire ~5 min after creation).
                let ips = permittedIps.Values |> Seq.toList
                if not (List.isEmpty ips) then createPermissions ips
            })
        | None -> ()

    /// Allocate the relay, then keep it (and permissions) alive.
    member _.Start() : Async<bool> = async {
        let! ok = allocate ()
        if ok then
            let t = new Timer((fun _ -> refresh ()), null, TimeSpan.FromMinutes 2.0, TimeSpan.FromMinutes 2.0)
            lock stateLock (fun () -> refreshTimer <- Some t)
        return ok
    }

    /// The TURN server endpoint — the mux routes packets from here to HandleFromTurn.
    member _.TurnServer = turnServer

    /// The relayed transport address to advertise as an ICE `relay` candidate.
    member _.RelayedAddress = lock stateLock (fun () -> relayed)

    /// Install TURN permissions for the given peer IPs.
    member _.PermitPeers(addrs: IPAddress list) = createPermissions addrs

    /// True if outbound to this endpoint must go through the relay.
    member _.IsRelayPeer(ep: IPEndPoint) = relayPeers.ContainsKey(ep.ToString())

    /// Wrap an outbound packet for a relay peer as a TURN Send indication.
    member _.Wrap(peer: IPEndPoint, data: byte[]) : byte[] =
        serialize
            { Type = SendIndication
              TransactionId = newTransactionId ()
              Attrs = [ XorPeerAddress peer; Data data ] }
            None

    /// Process a packet received from the TURN server. Returns the inner
    /// media packet + originating peer when it's a Data indication;
    /// otherwise correlates a pending request response and returns None.
    member _.HandleFromTurn(data: byte[]) : RelayedPacket option =
        match parse data with
        | None ->
            WebRtcLog.debugf "[TurnClient] <- unparseable packet (%d bytes)" data.Length
            None
        | Some msg ->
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

    member _.Dispose() =
        lock stateLock (fun () ->
            match refreshTimer with
            | Some t -> t.Dispose()
            | None -> ())

    interface IDisposable with
        member this.Dispose() = this.Dispose()
