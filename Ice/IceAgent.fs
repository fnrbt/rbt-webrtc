namespace Rbt.WebRtc.Ice

open System
open System.Net
open System.Net.NetworkInformation
open System.Net.Sockets
open System.Threading
open System.Threading.Tasks
open System.Collections.Concurrent
open System.Collections.Generic
open Rbt.WebRtc
open Rbt.WebRtc.Stun
open Rbt.WebRtc.Turn

type IceCandidate = {
    Foundation: string
    Component: int
    Transport: string
    Priority: uint32
    Address: IPAddress
    Port: int
    Type: string  // "host", "srflx", "prflx", "relay"
    RelatedAddress: IPAddress option
    RelatedPort: int option
}

module IceCandidate =
    let toSdpString (c: IceCandidate) =
        let base_ = sprintf "candidate:%s %d %s %u %s %d typ %s"
                        c.Foundation c.Component c.Transport c.Priority
                        (c.Address.ToString()) c.Port c.Type
        match c.RelatedAddress, c.RelatedPort with
        | Some ra, Some rp -> sprintf "%s raddr %s rport %d" base_ (ra.ToString()) rp
        | _ -> base_

    /// Parse an SDP candidate line ("a=candidate:..." or "candidate:...").
    /// Safely skips `.local` mDNS candidates and invalid lines by returning None.
    let tryParseSdp (line: string) : IceCandidate option =
        if String.IsNullOrWhiteSpace line then None
        else
            let trimmed = line.Trim()
            let withoutA =
                if trimmed.StartsWith("a=", StringComparison.OrdinalIgnoreCase) then trimmed.Substring(2)
                else trimmed
            let body =
                if withoutA.StartsWith("candidate:", StringComparison.OrdinalIgnoreCase) then withoutA.Substring(10)
                else withoutA
            let parts = body.Split([| ' '; '\t' |], StringSplitOptions.RemoveEmptyEntries)
            if parts.Length < 8 || parts.[6] <> "typ" then None
            else
                let addrStr = parts.[4]
                if addrStr.EndsWith(".local", StringComparison.OrdinalIgnoreCase) then None
                else
                    match Int32.TryParse(parts.[1]), UInt32.TryParse(parts.[3]), IPAddress.TryParse(addrStr), Int32.TryParse(parts.[5]) with
                    | (true, comp), (true, prio), (true, ip), (true, port) when comp >= 1 && port > 0 && port <= 65535 ->
                        let mutable raddr : IPAddress option = None
                        let mutable rport : int option = None
                        let mutable i = 8
                        while i + 1 < parts.Length do
                            if parts.[i] = "raddr" then
                                match IPAddress.TryParse(parts.[i + 1]) with
                                | true, rip -> raddr <- Some rip
                                | _ -> ()
                                i <- i + 2
                            elif parts.[i] = "rport" then
                                match Int32.TryParse(parts.[i + 1]) with
                                | true, rp when rp > 0 && rp <= 65535 -> rport <- Some rp
                                | _ -> ()
                                i <- i + 2
                            else
                                i <- i + 1
                        Some {
                            Foundation = parts.[0]
                            Component = comp
                            Transport = parts.[2].ToLowerInvariant()
                            Priority = prio
                            Address = ip
                            Port = port
                            Type = parts.[7].ToLowerInvariant()
                            RelatedAddress = raddr
                            RelatedPort = rport
                        }
                    | _ -> None

    /// RFC 8445 §5.1.2.1 candidate priority.
    let computePriority (typePreference: int) (localPreference: int) (component_: int) =
        (uint32 typePreference <<< 24) ||| (uint32 localPreference <<< 8) ||| uint32 (256 - component_)

    /// RFC 8445 §6.1.2.3 candidate pair priority.
    let computePairPriority (localRole: IceRole) (localPriority: uint32) (remotePriority: uint32) : uint64 =
        let g, d =
            match localRole with
            | Controlling -> uint64 localPriority, uint64 remotePriority
            | Controlled  -> uint64 remotePriority, uint64 localPriority
        let minGD = min g d
        let maxGD = max g d
        (minGD <<< 32) + (maxGD <<< 1) + (if g > d then 1UL else 0UL)

type IceState =
    | New
    | Gathering
    | Checking
    | Connected
    | Failed
    | Closed

type CandidatePairState =
    | Frozen
    | Waiting
    | InProgress
    | Succeeded
    | Failed

type CandidatePair = {
    Id: string
    Local: IceCandidate
    Remote: IceCandidate
    mutable Priority: uint64
    mutable State: CandidatePairState
    mutable Nominated: bool
    mutable UseCandidateSent: bool
    mutable PendingNomination: bool
    mutable LastCheckSentAt: int64
    mutable ChecksSent: int
    mutable LastConsentAt: int64
}

type IceAgentConfig = {
    StunServers: IPEndPoint list
    TurnServers: TurnServerConfig list
    LocalUfrag: string
    LocalPwd: string
    Role: IceRole
    TieBreaker: uint64 option
    IncludeLoopback: bool
    EnableIPv6: bool
    CheckIntervalMs: int
    ConsentIntervalMs: int
    MaxCheckRetransmissions: int
    AutoReceive: bool
}

module IceAgentConfig =
    let internal randomToken (len: int) =
        let chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
        String([| for _ in 1..len -> chars.[Random.Shared.Next(chars.Length)] |])

    let forRole (role: IceRole) =
        {
            StunServers = []
            TurnServers = []
            LocalUfrag = randomToken 8
            LocalPwd = randomToken 24
            Role = role
            TieBreaker = None
            IncludeLoopback = false
            EnableIPv6 = true
            CheckIntervalMs = 50
            ConsentIntervalMs = 5000
            MaxCheckRetransmissions = 10
            AutoReceive = true
        }

    let generate () = forRole Controlling

type private PendingTxKind =
    | StunGatherTx of tcs: TaskCompletionSource<IPEndPoint option>
    | ConnectivityCheckTx of pairId: string * sentRole: IceRole * useCandidate: bool
    | ConsentTx of pairId: string

type private PendingTx = {
    Kind: PendingTxKind
    SentAt: int64
}

/// RFC 8445 Full ICE agent with trickle ICE, candidate-pair checklist,
/// role conflict (487), consent freshness (RFC 7675), ICE restart, and TURN client.
type IceAgent(config: IceAgentConfig) as this =
    let stateLock = obj()
    let mutable state = IceState.New
    let mutable role = config.Role

    let nextTieBreaker () =
        match config.TieBreaker with
        | Some tb -> tb
        | None ->
            let b = Array.zeroCreate<byte> 8
            Random.Shared.NextBytes(b)
            BitConverter.ToUInt64(b, 0)

    let mutable tieBreaker = nextTieBreaker ()
    let mutable localUfrag = config.LocalUfrag
    let mutable localPwd = config.LocalPwd
    let mutable remoteUfrag = ""
    let mutable remotePwd = ""

    let localCandidates = ResizeArray<IceCandidate>()
    let remoteCandidates = ResizeArray<IceCandidate>()
    let checklist = ResizeArray<CandidatePair>()
    let pendingTxs = ConcurrentDictionary<string, PendingTx>()
    let allTurnClients = ConcurrentDictionary<TurnClient, unit>()
    let turnByRelay = ConcurrentDictionary<string, TurnClient>()

    let mutable nominatedPair : CandidatePair option = None
    let mutable nominatedEndpoint : IPEndPoint option = None
    let mutable socketV4 : Socket option = None
    let mutable socketV6 : Socket option = None
    let mutable localEndpoint : IPEndPoint option = None
    let mutable lastConsentSentAt = 0L
    let mutable checkTimer : Timer option = None
    let mutable loopCts = new CancellationTokenSource()
    let mutable disposed = false

    let onCandidateGathered = Event<IceCandidate>()
    let onStateChanged = Event<IceState>()
    let onRoleChanged = Event<IceRole>()
    let onDataReceived = Event<byte array * IPEndPoint>()

    let txKey (tx: byte array) = Convert.ToHexString tx

    let setStateLocked (newState: IceState) =
        if state <> newState then
            state <- newState
            Some newState
        else None

    let triggerState (s: IceState option) =
        match s with
        | Some st -> onStateChanged.Trigger st
        | None -> ()

    let findTurnForLocal (local: IceCandidate) : TurnClient option =
        if local.Type <> "relay" then None
        else
            let key = $"{local.Address}:{local.Port}"
            match turnByRelay.TryGetValue(key) with
            | true, tc -> Some tc
            | _ -> None

    let findSocketForFamily (family: AddressFamily) : Socket option =
        match family with
        | AddressFamily.InterNetworkV6 -> socketV6
        | _ -> socketV4

    let sendRawTo (ep: IPEndPoint) (data: byte array) =
        match findSocketForFamily ep.AddressFamily with
        | Some sock ->
            try sock.SendTo(data, ep) |> ignore
            with _ -> ()
        | None -> ()

    let sendForPair (pair: CandidatePair) (data: byte array) =
        let remoteEp = IPEndPoint(pair.Remote.Address, pair.Remote.Port)
        match findTurnForLocal pair.Local with
        | Some tc -> tc.SendToPeer(remoteEp, data)
        | None -> sendRawTo remoteEp data

    let makePairId (l: IceCandidate) (r: IceCandidate) =
        $"{l.Type}:{l.Address}:{l.Port}->{r.Type}:{r.Address}:{r.Port}"

    let sortChecklistLocked () =
        checklist.Sort(Comparison<CandidatePair>(fun a b -> compare b.Priority a.Priority))

    let recomputePrioritiesLocked () =
        for p in checklist do
            p.Priority <- IceCandidate.computePairPriority role p.Local.Priority p.Remote.Priority
        sortChecklistLocked ()

    let addPairsForLocalLocked (local: IceCandidate) (initialState: CandidatePairState) =
        let added = ResizeArray<CandidatePair>()
        for remote in remoteCandidates do
            if local.Component = remote.Component && local.Address.AddressFamily = remote.Address.AddressFamily then
                let id = makePairId local remote
                if not (checklist |> Seq.exists (fun p -> p.Id = id)) then
                    let p = {
                        Id = id
                        Local = local
                        Remote = remote
                        Priority = IceCandidate.computePairPriority role local.Priority remote.Priority
                        State = initialState
                        Nominated = false
                        UseCandidateSent = false
                        PendingNomination = false
                        LastCheckSentAt = 0L
                        ChecksSent = 0
                        LastConsentAt = Environment.TickCount64
                    }
                    checklist.Add(p)
                    added.Add(p)
        if added.Count > 0 then sortChecklistLocked ()
        List.ofSeq added

    let addPairsForRemoteLocked (remote: IceCandidate) =
        let added = ResizeArray<CandidatePair>()
        for local in localCandidates do
            if local.Component = remote.Component && local.Address.AddressFamily = remote.Address.AddressFamily then
                let id = makePairId local remote
                if not (checklist |> Seq.exists (fun p -> p.Id = id)) then
                    let initialState =
                        if local.Type = "relay" && not (turnByRelay.IsEmpty) then Frozen
                        else Waiting
                    let p = {
                        Id = id
                        Local = local
                        Remote = remote
                        Priority = IceCandidate.computePairPriority role local.Priority remote.Priority
                        State = initialState
                        Nominated = false
                        UseCandidateSent = false
                        PendingNomination = false
                        LastCheckSentAt = 0L
                        ChecksSent = 0
                        LastConsentAt = Environment.TickCount64
                    }
                    checklist.Add(p)
                    added.Add(p)
        if added.Count > 0 then sortChecklistLocked ()
        List.ofSeq added

    let buildCheckBytes (pair: CandidatePair) (currentRole: IceRole) (tb: uint64) (lUfrag: string) (rUfrag: string) (rPwd: string) (useCandidate: bool) =
        let txId = Array.zeroCreate<byte> 12
        Random.Shared.NextBytes txId
        let roleAttr =
            match currentRole with
            | Controlling -> IceControlling tb
            | Controlled  -> IceControlled tb
        let attrs = [
            yield Username $"{rUfrag}:{lUfrag}"
            yield Priority pair.Local.Priority
            yield roleAttr
            if useCandidate then yield UseCandidate
        ]
        let msg = {
            MessageType = StunMessageType.BindingRequest
            TransactionId = txId
            Attributes = attrs
        }
        let buf = Array.zeroCreate<byte> 512
        let len = StunMessage.serialize msg (Some rPwd) (buf.AsSpan())
        txId, buf.[..len - 1]

    let sendCheckForPair (pair: CandidatePair) (withUseCandidate: bool) (isConsent: bool) =
        let prep =
            lock stateLock (fun () ->
                if state = Closed || remoteUfrag = "" || remotePwd = "" then None
                else
                    let now = Environment.TickCount64
                    if not isConsent then
                        pair.State <- InProgress
                        pair.LastCheckSentAt <- now
                        pair.ChecksSent <- pair.ChecksSent + 1
                        if withUseCandidate then pair.UseCandidateSent <- true
                    else
                        lastConsentSentAt <- now
                    let txId, bytes = buildCheckBytes pair role tieBreaker localUfrag remoteUfrag remotePwd (if isConsent then false else pair.UseCandidateSent)
                    let kind =
                        if isConsent then ConsentTx pair.Id
                        else ConnectivityCheckTx(pair.Id, role, pair.UseCandidateSent)
                    pendingTxs.[txKey txId] <- { Kind = kind; SentAt = now }
                    Some bytes)
        match prep with
        | Some bytes -> sendForPair pair bytes
        | None -> ()

    let gatherLocalAddresses (family: AddressFamily) (includeLoopback: bool) : IPAddress list =
        let found = ResizeArray<IPAddress>()
        try
            for ni in NetworkInterface.GetAllNetworkInterfaces() do
                if ni.OperationalStatus = OperationalStatus.Up then
                    for ua in ni.GetIPProperties().UnicastAddresses do
                        let addr = ua.Address
                        if addr.AddressFamily = family then
                            let isLinkLocal =
                                addr.IsIPv6LinkLocal
                                || (family = AddressFamily.InterNetwork && let b = addr.GetAddressBytes() in b.[0] = 169uy && b.[1] = 254uy)
                            if not isLinkLocal then
                                if not (IPAddress.IsLoopback addr) || includeLoopback then
                                    if not (found.Contains addr) then found.Add addr
        with _ -> ()
        if found.Count = 0 && family = AddressFamily.InterNetwork then
            found.Add IPAddress.Loopback
        List.ofSeq found

    let startSocketLoop (sock: Socket) (ct: CancellationToken) =
        Task.Run(Func<Task>(fun () -> task {
            let buf = Array.zeroCreate<byte> 4096
            let anyEp : EndPoint =
                if sock.AddressFamily = AddressFamily.InterNetworkV6 then IPEndPoint(IPAddress.IPv6Any, 0)
                else IPEndPoint(IPAddress.Any, 0)
            while not ct.IsCancellationRequested && not disposed do
                try
                    let! res = sock.ReceiveFromAsync(buf.AsMemory(), SocketFlags.None, anyEp, ct)
                    if res.ReceivedBytes > 0 then
                        let pkt = buf.[..res.ReceivedBytes - 1]
                        let from = res.RemoteEndPoint :?> IPEndPoint
                        this.ProcessIncomingDatagram pkt from
                with
                | :? OperationCanceledException -> ()
                | :? ObjectDisposedException -> ()
                | :? SocketException -> ()
                | _ -> ()
        }), ct) |> ignore

    let runPeriodicTick () =
        let actions = ResizeArray<unit -> unit>()
        let mutable stateChange : IceState option = None
        lock stateLock (fun () ->
            if state = Checking || state = Connected then
                let now = Environment.TickCount64

                // 1. Retransmit timed-out InProgress checks or send next Waiting check
                let mutable sentOne = false
                for p in checklist do
                    if not sentOne then
                        match p.State with
                        | Waiting when remoteUfrag <> "" && remotePwd <> "" ->
                            sentOne <- true
                            let withUse = (role = Controlling && nominatedPair.IsNone && p.UseCandidateSent)
                            actions.Add(fun () -> sendCheckForPair p withUse false)
                        | InProgress ->
                            let rto = min 1600L (100L <<< min 4 (max 0 (p.ChecksSent - 1)))
                            if now - p.LastCheckSentAt >= rto then
                                if p.ChecksSent >= config.MaxCheckRetransmissions then
                                    p.State <- CandidatePairState.Failed
                                elif remoteUfrag <> "" && remotePwd <> "" then
                                    sentOne <- true
                                    actions.Add(fun () -> sendCheckForPair p p.UseCandidateSent false)
                        | _ -> ()

                // 2. If Controlling and a Succeeded pair needs nomination (or beats current nominated)
                if role = Controlling then
                    let bestSucceeded =
                        checklist
                        |> Seq.filter (fun p -> p.State = Succeeded)
                        |> Seq.tryHead
                    match bestSucceeded, nominatedPair with
                    | Some best, None when not best.UseCandidateSent && remoteUfrag <> "" && remotePwd <> "" ->
                        best.UseCandidateSent <- true
                        actions.Add(fun () -> sendCheckForPair best true false)
                    | Some best, Some nom when best.Priority > nom.Priority && not best.UseCandidateSent && remoteUfrag <> "" && remotePwd <> "" ->
                        best.UseCandidateSent <- true
                        actions.Add(fun () -> sendCheckForPair best true false)
                    | _ -> ()

                // 3. Check failure if all pairs failed during Checking
                if state = Checking && checklist.Count > 0 then
                    let anyActive =
                        checklist |> Seq.exists (fun p ->
                            p.State = Frozen || p.State = Waiting || p.State = InProgress || p.State = Succeeded)
                    if not anyActive then
                        stateChange <- setStateLocked IceState.Failed

                // 4. Consent freshness (RFC 7675) when Connected
                if state = Connected then
                    match nominatedPair with
                    | Some nom ->
                        if now - nom.LastConsentAt >= int64 (config.ConsentIntervalMs * 4) then
                            stateChange <- setStateLocked IceState.Failed
                        elif now - nom.LastConsentAt >= int64 config.ConsentIntervalMs
                             && now - lastConsentSentAt >= int64 config.ConsentIntervalMs then
                            actions.Add(fun () -> sendCheckForPair nom false true)
                    | None -> ()
        )
        triggerState stateChange
        for a in actions do a ()

    let startCheckTimerLocked () =
        match checkTimer with
        | Some _ -> ()
        | None ->
            let interval = max 10 config.CheckIntervalMs
            let t = new Timer(TimerCallback(fun _ -> runPeriodicTick ()), null, interval, interval)
            checkTimer <- Some t

    let findMatchingPairLocked (from: IPEndPoint) (viaTurn: TurnClient option) : CandidatePair option =
        let matchLocal (l: IceCandidate) =
            match viaTurn with
            | Some tc ->
                match tc.RelayedAddress with
                | Some rEp -> l.Type = "relay" && l.Address.Equals(rEp.Address) && l.Port = rEp.Port
                | None -> false
            | None ->
                l.Type <> "relay" && l.Address.AddressFamily = from.AddressFamily
        checklist
        |> Seq.tryFind (fun p ->
            matchLocal p.Local && p.Remote.Address.Equals(from.Address) && p.Remote.Port = from.Port)

    let addPrflxRemoteLocked (from: IPEndPoint) (prioOpt: uint32 option) (viaTurn: TurnClient option) : CandidatePair option =
        let existing =
            remoteCandidates
            |> Seq.tryFind (fun r -> r.Address.Equals(from.Address) && r.Port = from.Port)
        let remote =
            match existing with
            | Some r -> r
            | None ->
                let r = {
                    Foundation = $"prflx-{remoteCandidates.Count + 1}"
                    Component = 1
                    Transport = "udp"
                    Priority = defaultArg prioOpt (IceCandidate.computePriority 110 65535 1)
                    Address = from.Address
                    Port = from.Port
                    Type = "prflx"
                    RelatedAddress = None
                    RelatedPort = None
                }
                remoteCandidates.Add(r)
                let newPairs = addPairsForRemoteLocked r
                for p in newPairs do
                    if p.State = Frozen then p.State <- Waiting
                r
        findMatchingPairLocked from viaTurn

    let handleStunPacket (data: byte array) (from: IPEndPoint) (viaTurn: TurnClient option) : bool =
        match StunMessage.parse (ReadOnlySpan data) with
        | Error _ -> true
        | Ok msg ->
            let sendReply (replyBytes: byte array) =
                match viaTurn with
                | Some tc -> tc.SendToPeer(from, replyBytes)
                | None -> sendRawTo from replyBytes

            match msg.MessageType with
            | StunMessageType.BindingRequest ->
                match StunBinding.parseRequest msg with
                | Error _ -> true
                | Ok req ->
                    let authResult =
                        lock stateLock (fun () ->
                            match req.Username with
                            | None -> Error (400, "Bad Request")
                            | Some u ->
                                let parts = u.Split(':')
                                if parts.Length < 2 || parts.[0] <> localUfrag then
                                    Error (401, "Unauthorized")
                                elif not (StunMessage.verifyIntegrity msg (ReadOnlySpan data) localPwd) then
                                    Error (401, "Unauthorized")
                                else
                                    Ok ())
                    match authResult with
                    | Error (code, reason) ->
                        let err = StunBinding.createErrorResponse msg.TransactionId code reason
                        let buf = Array.zeroCreate<byte> 256
                        let len = StunMessage.serialize err None (buf.AsSpan())
                        sendReply buf.[..len - 1]
                        true
                    | Ok () ->
                        let mutable roleConflict = false
                        let mutable flippedRole : IceRole option = None
                        let mutable stateChange : IceState option = None
                        let mutable pairToTrigger : CandidatePair option = None
                        let pwdForReply = lock stateLock (fun () -> localPwd)

                        lock stateLock (fun () ->
                            match req.IceRole with
                            | Some (Controlling, peerTie) when role = Controlling ->
                                if tieBreaker >= peerTie then
                                    roleConflict <- true
                                else
                                    role <- Controlled
                                    recomputePrioritiesLocked ()
                                    flippedRole <- Some Controlled
                            | Some (Controlled, peerTie) when role = Controlled ->
                                if tieBreaker < peerTie then
                                    roleConflict <- true
                                else
                                    role <- Controlling
                                    recomputePrioritiesLocked ()
                                    flippedRole <- Some Controlling
                            | _ -> ()

                            if not roleConflict then
                                let pairOpt =
                                    match findMatchingPairLocked from viaTurn with
                                    | Some p -> Some p
                                    | None -> addPrflxRemoteLocked from req.Priority viaTurn
                                match pairOpt with
                                | Some pair ->
                                    pair.LastConsentAt <- Environment.TickCount64
                                    if role = Controlled && req.UseCandidate then
                                        if pair.State = Succeeded then
                                            pair.Nominated <- true
                                            nominatedPair <- Some pair
                                            nominatedEndpoint <- Some from
                                            stateChange <- setStateLocked Connected
                                        else
                                            pair.PendingNomination <- true
                                    if pair.State <> Succeeded && remoteUfrag <> "" && remotePwd <> "" then
                                        pairToTrigger <- Some pair
                                | None -> ())

                        match flippedRole with
                        | Some r -> onRoleChanged.Trigger r
                        | None -> ()
                        triggerState stateChange

                        if roleConflict then
                            let err = StunBinding.createErrorResponse msg.TransactionId 487 "Role Conflict"
                            let buf = Array.zeroCreate<byte> 256
                            let len = StunMessage.serialize err (Some pwdForReply) (buf.AsSpan())
                            sendReply buf.[..len - 1]
                        else
                            let resp = StunBinding.createSuccessResponse msg.TransactionId from (Some "Rbt.WebRtc/1.0")
                            let buf = Array.zeroCreate<byte> 512
                            let len = StunMessage.serialize resp (Some pwdForReply) (buf.AsSpan())
                            sendReply buf.[..len - 1]
                            match pairToTrigger with
                            | Some p -> sendCheckForPair p false false
                            | None -> ()
                        true

            | StunMessageType.BindingResponse ->
                let key = txKey msg.TransactionId
                match pendingTxs.TryRemove(key) with
                | true, pending ->
                    match pending.Kind with
                    | StunGatherTx tcs ->
                        let xorEp = msg.Attributes |> List.tryPick (function XorMappedAddress ep -> Some ep | _ -> None)
                        tcs.TrySetResult xorEp |> ignore
                        true
                    | ConnectivityCheckTx (pairId, _, withUseCandidate) ->
                        let integrityOk =
                            let rPwd = lock stateLock (fun () -> remotePwd)
                            rPwd = "" || StunMessage.verifyIntegrity msg (ReadOnlySpan data) rPwd
                        if integrityOk then
                            let mutable gatheredPrflx : IceCandidate option = None
                            let mutable stateChange : IceState option = None
                            let mutable pairToNominate : CandidatePair option = None

                            lock stateLock (fun () ->
                                // Check for prflx local candidate from XOR-MAPPED-ADDRESS
                                match msg.Attributes |> List.tryPick (function XorMappedAddress ep -> Some ep | _ -> None) with
                                | Some mappedEp ->
                                    let known =
                                        localCandidates
                                        |> Seq.exists (fun l -> l.Address.Equals(mappedEp.Address) && l.Port = mappedEp.Port)
                                    if not known then
                                        let baseCand =
                                            localCandidates
                                            |> Seq.tryFind (fun l -> l.Address.AddressFamily = mappedEp.AddressFamily)
                                        let prflx = {
                                            Foundation = $"prflx-{localCandidates.Count + 1}"
                                            Component = 1
                                            Transport = "udp"
                                            Priority = IceCandidate.computePriority 110 (65535 - localCandidates.Count) 1
                                            Address = mappedEp.Address
                                            Port = mappedEp.Port
                                            Type = "prflx"
                                            RelatedAddress = baseCand |> Option.map (fun b -> b.Address)
                                            RelatedPort = baseCand |> Option.map (fun b -> b.Port)
                                        }
                                        localCandidates.Add(prflx)
                                        addPairsForLocalLocked prflx Waiting |> ignore
                                        gatheredPrflx <- Some prflx
                                | None -> ()

                                match checklist |> Seq.tryFind (fun p -> p.Id = pairId) with
                                | Some pair ->
                                    pair.State <- Succeeded
                                    pair.LastConsentAt <- Environment.TickCount64
                                    let remoteEp = IPEndPoint(pair.Remote.Address, pair.Remote.Port)
                                    if withUseCandidate || pair.PendingNomination then
                                        pair.Nominated <- true
                                        nominatedPair <- Some pair
                                        nominatedEndpoint <- Some remoteEp
                                        stateChange <- setStateLocked Connected
                                    elif role = Controlling then
                                        let shouldNominate =
                                            match nominatedPair with
                                            | None -> true
                                            | Some nom -> pair.Priority > nom.Priority
                                        if shouldNominate && not pair.UseCandidateSent then
                                            pair.UseCandidateSent <- true
                                            pairToNominate <- Some pair
                                | None -> ())

                            match gatheredPrflx with
                            | Some c -> onCandidateGathered.Trigger c
                            | None -> ()
                            triggerState stateChange
                            match pairToNominate with
                            | Some p -> sendCheckForPair p true false
                            | None -> ()
                        true
                    | ConsentTx pairId ->
                        let integrityOk =
                            let rPwd = lock stateLock (fun () -> remotePwd)
                            rPwd = "" || StunMessage.verifyIntegrity msg (ReadOnlySpan data) rPwd
                        if integrityOk then
                            lock stateLock (fun () ->
                                match checklist |> Seq.tryFind (fun p -> p.Id = pairId) with
                                | Some p -> p.LastConsentAt <- Environment.TickCount64
                                | None -> ())
                        true
                | _ -> true

            | StunMessageType.BindingErrorResponse ->
                let key = txKey msg.TransactionId
                match pendingTxs.TryRemove(key) with
                | true, pending ->
                    let errCode = msg.Attributes |> List.tryPick (function ErrorCode (c, _) -> Some c | _ -> None)
                    match pending.Kind, errCode with
                    | ConnectivityCheckTx (pairId, sentRole, _), Some 487 ->
                        let newRole =
                            match sentRole with
                            | Controlling -> Controlled
                            | Controlled  -> Controlling
                        let mutable roleChangedTo : IceRole option = None
                        let mutable pairToRetry : CandidatePair option = None
                        lock stateLock (fun () ->
                            if role <> newRole then
                                role <- newRole
                                recomputePrioritiesLocked ()
                                roleChangedTo <- Some newRole
                            match checklist |> Seq.tryFind (fun p -> p.Id = pairId) with
                            | Some p ->
                                p.State <- Waiting
                                p.ChecksSent <- 0
                                pairToRetry <- Some p
                            | None -> ())
                        match roleChangedTo with
                        | Some r -> onRoleChanged.Trigger r
                        | None -> ()
                        match pairToRetry with
                        | Some p -> sendCheckForPair p false false
                        | None -> ()
                    | _ -> ()
                | _ -> ()
                true
            | _ -> true

    let emitLocalCandidate (c: IceCandidate) =
        let added =
            lock stateLock (fun () ->
                if localCandidates |> Seq.exists (fun x -> x.Type = c.Type && x.Address.Equals(c.Address) && x.Port = c.Port) then
                    false
                else
                    localCandidates.Add(c)
                    addPairsForLocalLocked c Waiting |> ignore
                    true)
        if added then onCandidateGathered.Trigger c

    let permitRemoteOnTurns (addr: IPAddress) (pairs: CandidatePair list) =
        let relayPairs = pairs |> List.filter (fun p -> p.Local.Type = "relay")
        if not (List.isEmpty relayPairs) then
            for p in relayPairs do
                match findTurnForLocal p.Local with
                | Some tc ->
                    Async.Start(async {
                        let! ok = tc.PermitPeersAsync([ addr ])
                        let isActive =
                            lock stateLock (fun () ->
                                p.State <- if ok then Waiting else CandidatePairState.Failed
                                state = Checking || state = Connected)
                        if ok && isActive then
                            sendCheckForPair p false false
                    }, loopCts.Token)
                | None ->
                    lock stateLock (fun () -> p.State <- CandidatePairState.Failed)

    let closeInternal (isRestart: bool) =
        let oldTimer, oldS4, oldS6, oldTurns =
            lock stateLock (fun () ->
                if not isRestart then state <- Closed
                let t = checkTimer
                checkTimer <- None
                let s4 = socketV4
                socketV4 <- None
                let s6 = socketV6
                socketV6 <- None
                localEndpoint <- None
                let turns = allTurnClients.Keys |> Seq.toList
                allTurnClients.Clear()
                turnByRelay.Clear()
                t, s4, s6, turns)
        loopCts.Cancel()
        for kv in pendingTxs do
            match kv.Value.Kind with
            | StunGatherTx tcs -> tcs.TrySetResult None |> ignore
            | _ -> ()
        pendingTxs.Clear()
        match oldTimer with Some t -> t.Dispose() | None -> ()
        for tc in oldTurns do tc.Dispose()
        match oldS4 with Some s -> (try s.Close(); s.Dispose() with _ -> ()) | None -> ()
        match oldS6 with Some s -> (try s.Close(); s.Dispose() with _ -> ()) | None -> ()

    // ---- Public Properties ----

    member _.State = lock stateLock (fun () -> state)
    member _.Role = lock stateLock (fun () -> role)
    member _.TieBreaker = lock stateLock (fun () -> tieBreaker)
    member _.LocalUfrag = lock stateLock (fun () -> localUfrag)
    member _.LocalPwd = lock stateLock (fun () -> localPwd)
    member _.LocalCandidates = lock stateLock (fun () -> List.ofSeq localCandidates)
    member _.RemoteCandidates = lock stateLock (fun () -> List.ofSeq remoteCandidates)
    member _.CandidatePairs = lock stateLock (fun () -> List.ofSeq checklist)
    member _.NominatedPair = lock stateLock (fun () -> nominatedPair)
    member _.NominatedEndpoint = lock stateLock (fun () -> nominatedEndpoint)
    member _.Socket = lock stateLock (fun () -> socketV4)
    member _.SocketV6 = lock stateLock (fun () -> socketV6)
    member _.LocalEndpoint = lock stateLock (fun () -> localEndpoint)

    [<CLIEvent>]
    member _.OnCandidateGathered = onCandidateGathered.Publish
    [<CLIEvent>]
    member _.OnStateChanged = onStateChanged.Publish
    [<CLIEvent>]
    member _.OnRoleChanged = onRoleChanged.Publish
    [<CLIEvent>]
    member _.OnDataReceived = onDataReceived.Publish

    member _.SetRemoteCredentials (ufrag: string) (pwd: string) =
        lock stateLock (fun () ->
            remoteUfrag <- ufrag
            remotePwd <- pwd)

    /// Add a trickled or SDP remote candidate dynamically (even while Checking or Connected).
    member _.AddRemoteCandidate (candidate: IceCandidate) =
        if candidate.Port <= 0 || candidate.Port > 65535 then ()
        elif candidate.Address.Equals(IPAddress.Any) || candidate.Address.Equals(IPAddress.IPv6Any) || candidate.Address.Equals(IPAddress.None) then ()
        else
            let newPairs, needTrigger =
                lock stateLock (fun () ->
                    let already =
                        remoteCandidates
                        |> Seq.exists (fun r -> r.Address.Equals(candidate.Address) && r.Port = candidate.Port && r.Type = candidate.Type)
                    if not already then
                        remoteCandidates.Add(candidate)
                    let added = addPairsForRemoteLocked candidate
                    let directPairs = added |> List.filter (fun p -> p.Local.Type <> "relay")
                    added, (if state = Checking || state = Connected then directPairs else []))

            permitRemoteOnTurns candidate.Address newPairs

            // Trigger an immediate connectivity check for newly trickled direct pairs
            for p in needTrigger do
                if lock stateLock (fun () -> remoteUfrag <> "" && remotePwd <> "") then
                    sendCheckForPair p false false

    /// Parse and add an SDP candidate line; safely ignores `.local` mDNS candidates.
    member this.AddRemoteCandidateFromSdp (sdpLine: string) : bool =
        match IceCandidate.tryParseSdp sdpLine with
        | Some c ->
            this.AddRemoteCandidate c
            true
        | None -> false

    /// Backwards-compatible helper to register a single remote host endpoint.
    member this.SetRemoteCandidate (endpoint: IPEndPoint) =
        this.AddRemoteCandidate {
            Foundation = "1"
            Component = 1
            Transport = "udp"
            Priority = IceCandidate.computePriority 126 65535 1
            Address = endpoint.Address
            Port = endpoint.Port
            Type = "host"
            RelatedAddress = None
            RelatedPort = None
        }

    /// Process a raw datagram received on the UDP socket (handling TURN unwrapping if from a TURN server).
    member internal _.ProcessIncomingDatagram (data: byte array) (from: IPEndPoint) =
        let udpTurn =
            allTurnClients.Keys
            |> Seq.tryFind (fun tc -> not tc.Config.IsTls && tc.TurnServer.Equals(from))
        match udpTurn with
        | Some tc ->
            match tc.HandleFromTurn(data) with
            | Some relayed -> this.ProcessUnwrappedPacket relayed.Inner relayed.Peer (Some tc)
            | None -> ()
        | None ->
            this.ProcessUnwrappedPacket data from None

    member private _.ProcessUnwrappedPacket (data: byte array) (from: IPEndPoint) (viaTurn: TurnClient option) =
        if StunMessage.isStunPacket (ReadOnlySpan data) then
            handleStunPacket data from viaTurn |> ignore
        else
            onDataReceived.Trigger(data, from)

    /// Process an incoming packet manually (for callers pumping their own socket).
    /// Returns true if it was a STUN or TURN control packet.
    member this.HandlePacket (data: byte array) (from: IPEndPoint) : bool =
        let udpTurn =
            allTurnClients.Keys
            |> Seq.tryFind (fun tc -> not tc.Config.IsTls && tc.TurnServer.Equals(from))
        match udpTurn with
        | Some tc ->
            match tc.HandleFromTurn(data) with
            | Some relayed ->
                if StunMessage.isStunPacket (ReadOnlySpan relayed.Inner) then
                    handleStunPacket relayed.Inner relayed.Peer (Some tc)
                else
                    onDataReceived.Trigger(relayed.Inner, relayed.Peer)
                    false
            | None -> true
        | None ->
            if StunMessage.isStunPacket (ReadOnlySpan data) then
                handleStunPacket data from None
            else
                false

    /// Gather host, server-reflexive (STUN), and relayed (TURN) candidates asynchronously.
    member this.GatherCandidatesAsync () : Async<unit> = async {
        let stateEvt =
            lock stateLock (fun () ->
                if state = Closed then invalidOp "IceAgent is closed"
                if loopCts.IsCancellationRequested then
                    loopCts.Dispose()
                    loopCts <- new CancellationTokenSource()
                setStateLocked Gathering)
        triggerState stateEvt

        let s4 = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp)
        s4.Bind(IPEndPoint(IPAddress.Any, 0))
        let ep4 = s4.LocalEndPoint :?> IPEndPoint

        let s6Opt =
            if config.EnableIPv6 && Socket.OSSupportsIPv6 then
                try
                    let s6 = new Socket(AddressFamily.InterNetworkV6, SocketType.Dgram, ProtocolType.Udp)
                    s6.DualMode <- false
                    s6.Bind(IPEndPoint(IPAddress.IPv6Any, 0))
                    Some s6
                with _ -> None
            else None

        lock stateLock (fun () ->
            socketV4 <- Some s4
            socketV6 <- s6Opt
            localEndpoint <- Some ep4)

        let ct = loopCts.Token
        if config.AutoReceive then
            startSocketLoop s4 ct
            match s6Opt with Some s6 -> startSocketLoop s6 ct | None -> ()

        // 1. Host candidates (IPv4 + IPv6)
        let addrs4 = gatherLocalAddresses AddressFamily.InterNetwork config.IncludeLoopback
        addrs4 |> List.iteri (fun idx addr ->
            emitLocalCandidate {
                Foundation = $"h4-{idx + 1}"
                Component = 1
                Transport = "udp"
                Priority = IceCandidate.computePriority 126 (65535 - idx) 1
                Address = addr
                Port = ep4.Port
                Type = "host"
                RelatedAddress = None
                RelatedPort = None
            })

        match s6Opt with
        | Some s6 ->
            let ep6 = s6.LocalEndPoint :?> IPEndPoint
            let addrs6 = gatherLocalAddresses AddressFamily.InterNetworkV6 config.IncludeLoopback
            addrs6 |> List.iteri (fun idx addr ->
                emitLocalCandidate {
                    Foundation = $"h6-{idx + 1}"
                    Component = 1
                    Transport = "udp"
                    Priority = IceCandidate.computePriority 126 (65535 - idx - 64) 1
                    Address = addr
                    Port = ep6.Port
                    Type = "host"
                    RelatedAddress = None
                    RelatedPort = None
                })
        | None -> ()

        // 2. Server-reflexive candidates via STUN servers
        for idx, stunServer in config.StunServers |> List.indexed do
            try
                let txId = Array.zeroCreate<byte> 12
                Random.Shared.NextBytes txId
                let req = {
                    MessageType = StunMessageType.BindingRequest
                    TransactionId = txId
                    Attributes = []
                }
                let buf = Array.zeroCreate<byte> 256
                let len = StunMessage.serialize req None (buf.AsSpan())
                let tcs = TaskCompletionSource<IPEndPoint option>(TaskCreationOptions.RunContinuationsAsynchronously)
                let key = txKey txId
                pendingTxs.[key] <- { Kind = StunGatherTx tcs; SentAt = Environment.TickCount64 }

                sendRawTo stunServer buf.[..len - 1]
                if not config.AutoReceive then
                    // Synchronous fallback when AutoReceive is disabled
                    let sock = findSocketForFamily stunServer.AddressFamily |> Option.defaultValue s4
                    sock.ReceiveTimeout <- 1500
                    let rbuf = Array.zeroCreate<byte> 512
                    let mutable fromEp : EndPoint = IPEndPoint(IPAddress.Any, 0)
                    try
                        let n = sock.ReceiveFrom(rbuf, &fromEp)
                        this.ProcessIncomingDatagram rbuf.[..n - 1] (fromEp :?> IPEndPoint)
                    with _ -> ()
                    sock.ReceiveTimeout <- 0

                let! _ = Async.AwaitTask(Task.WhenAny(tcs.Task, Task.Delay(1500, ct)))
                pendingTxs.TryRemove(key) |> ignore
                if tcs.Task.IsCompletedSuccessfully then
                    match tcs.Task.Result with
                    | Some xorEp ->
                        let relAddr, relPort =
                            if xorEp.AddressFamily = AddressFamily.InterNetworkV6 then
                                match s6Opt with
                                | Some s6 ->
                                    let e6 = s6.LocalEndPoint :?> IPEndPoint
                                    Some e6.Address, Some e6.Port
                                | None -> None, None
                            else
                                Some (List.head addrs4), Some ep4.Port
                        emitLocalCandidate {
                            Foundation = $"srflx-{idx + 1}"
                            Component = 1
                            Transport = "udp"
                            Priority = IceCandidate.computePriority 100 (65535 - idx) 1
                            Address = xorEp.Address
                            Port = xorEp.Port
                            Type = "srflx"
                            RelatedAddress = relAddr
                            RelatedPort = relPort
                        }
                    | None -> ()
            with _ -> ()

        // 3. Relayed candidates via TURN servers
        for idx, turnCfg in config.TurnServers |> List.indexed do
            try
                let sendUdp bytes = sendRawTo turnCfg.Endpoint bytes
                let mutable tcRef : TurnClient option = None
                let onRelayed (pkt: RelayedPacket) =
                    match tcRef with
                    | Some tc -> this.ProcessUnwrappedPacket pkt.Inner pkt.Peer (Some tc)
                    | None -> ()
                let tc = new TurnClient(turnCfg, sendUdp, onRelayed)
                tcRef <- Some tc
                allTurnClients.[tc] <- ()
                let! ok = tc.Start()
                if ok then
                    match tc.RelayedAddress with
                    | Some relayEp ->
                        turnByRelay.[$"{relayEp.Address}:{relayEp.Port}"] <- tc
                        let remoteIps =
                            lock stateLock (fun () ->
                                remoteCandidates |> Seq.map (fun r -> r.Address) |> Seq.distinct |> Seq.toList)
                        if not (List.isEmpty remoteIps) then
                            let! _ = tc.PermitPeersAsync(remoteIps)
                            ()
                        let relCand = {
                            Foundation = $"relay-{idx + 1}"
                            Component = 1
                            Transport = "udp"
                            Priority = IceCandidate.computePriority 0 (65535 - idx) 1
                            Address = relayEp.Address
                            Port = relayEp.Port
                            Type = "relay"
                            RelatedAddress = Some (List.head addrs4)
                            RelatedPort = Some ep4.Port
                        }
                        emitLocalCandidate relCand
                    | None ->
                        allTurnClients.TryRemove(tc) |> ignore
                        tc.Dispose()
                else
                    allTurnClients.TryRemove(tc) |> ignore
                    tc.Dispose()
            with _ -> ()

        let checkingEvt =
            lock stateLock (fun () ->
                startCheckTimerLocked ()
                if state = Gathering then setStateLocked Checking
                else None)
        triggerState checkingEvt
    }

    /// Gather host, srflx, and relay candidates synchronously.
    member this.GatherCandidates () =
        this.GatherCandidatesAsync () |> Async.RunSynchronously

    /// Trigger a STUN connectivity check on the highest-priority pending/active pair.
    member _.SendBindingRequest () =
        let pairOpt =
            lock stateLock (fun () ->
                if checklist.Count > 0 then Some checklist.[0]
                else None)
        match pairOpt with
        | Some p -> sendCheckForPair p (lock stateLock (fun () -> role = Controlling)) false
        | None -> ()

    /// Trigger an RFC 7675 consent freshness check on the nominated pair.
    member _.SendConsentCheck () =
        let nomOpt = lock stateLock (fun () -> nominatedPair)
        match nomOpt with
        | Some nom -> sendCheckForPair nom false true
        | None -> ()

    /// RFC 8445 §9.1.1 ICE restart: rotate ufrag/pwd, clear old pairs, re-gather.
    member this.RestartIce () =
        closeInternal true
        lock stateLock (fun () ->
            let mutable nextUfrag = IceAgentConfig.randomToken 8
            while nextUfrag = localUfrag do
                nextUfrag <- IceAgentConfig.randomToken 8
            let mutable nextPwd = IceAgentConfig.randomToken 24
            while nextPwd = localPwd do
                nextPwd <- IceAgentConfig.randomToken 24
            localUfrag <- nextUfrag
            localPwd <- nextPwd
            remoteUfrag <- ""
            remotePwd <- ""
            role <- config.Role
            tieBreaker <- nextTieBreaker ()
            localCandidates.Clear()
            remoteCandidates.Clear()
            checklist.Clear()
            nominatedPair <- None
            nominatedEndpoint <- None
            lastConsentSentAt <- 0L
            state <- IceState.New)
        this.GatherCandidates()

    /// Send raw application data to the nominated endpoint (wrapping in TURN SendIndication if relayed).
    member _.SendData (data: byte array) =
        let target = lock stateLock (fun () -> nominatedPair, nominatedEndpoint)
        match target with
        | Some pair, _ -> sendForPair pair data
        | None, Some ep -> sendRawTo ep data
        | None, None -> ()

    member _.Close () =
        let shouldTrigger =
            lock stateLock (fun () -> state <> Closed)
        closeInternal false
        if shouldTrigger then
            onStateChanged.Trigger Closed

    interface IDisposable with
        member this.Dispose() =
            if not disposed then
                this.Close()
                disposed <- true
                loopCts.Dispose()
