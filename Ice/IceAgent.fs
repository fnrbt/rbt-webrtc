namespace Rbt.WebRtc.Ice

open System
open System.Net
open System.Net.Sockets
open System.Threading
open System.Threading.Tasks
open System.Collections.Concurrent
open Rbt.WebRtc
open Rbt.WebRtc.Rtp
open Rbt.WebRtc.Stun

type IceCandidate = {
    Foundation: string
    Component: int
    Transport: string
    Priority: uint32
    Address: IPAddress
    Port: int
    Type: string  // "host" or "srflx"
    RelatedAddress: IPAddress option
    RelatedPort: int option
}

module IceCandidate =
    let toSdpString (c: IceCandidate) =
        let base_ = sprintf "candidate:%s %d %s %d %s %d typ %s"
                        c.Foundation c.Component c.Transport c.Priority
                        (c.Address.ToString()) c.Port c.Type
        match c.RelatedAddress, c.RelatedPort with
        | Some ra, Some rp -> sprintf "%s raddr %s rport %d" base_ (ra.ToString()) rp
        | _ -> base_

    let computePriority (typePreference: int) (localPreference: int) (component_: int) =
        uint32 ((typePreference <<< 24) ||| (localPreference <<< 8) ||| (256 - component_))

type IceState =
    | New
    | Gathering
    | Checking
    | Connected
    | Failed
    | Closed

type IceAgentConfig = {
    StunServers: IPEndPoint list
    LocalUfrag: string
    LocalPwd: string
}

module IceAgentConfig =
    let generate () =
        let random = Random()
        let chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
        let ufrag = String([| for _ in 1..8 -> chars.[random.Next(chars.Length)] |])
        let pwd = String([| for _ in 1..24 -> chars.[random.Next(chars.Length)] |])
        { StunServers = []; LocalUfrag = ufrag; LocalPwd = pwd }

type IceAgent(config: IceAgentConfig) =
    let mutable state = IceState.New
    let localCandidates = ConcurrentBag<IceCandidate>()
    let mutable remoteUfrag = ""
    let mutable remotePwd = ""
    let mutable remoteEndpoint: IPEndPoint option = None
    let mutable nominatedEndpoint: IPEndPoint option = None
    let mutable socket: Socket option = None
    let mutable localEndpoint: IPEndPoint option = None
    let onCandidateGathered = Event<IceCandidate>()
    let onStateChanged = Event<IceState>()
    let cts = new CancellationTokenSource()

    member _.State = state
    member _.LocalUfrag = config.LocalUfrag
    member _.LocalPwd = config.LocalPwd
    member _.LocalCandidates = localCandidates |> Seq.toList
    member _.NominatedEndpoint = nominatedEndpoint
    member _.Socket = socket
    member _.LocalEndpoint = localEndpoint

    [<CLIEvent>]
    member _.OnCandidateGathered = onCandidateGathered.Publish
    [<CLIEvent>]
    member _.OnStateChanged = onStateChanged.Publish

    member private this.SetState s =
        state <- s
        onStateChanged.Trigger s

    member _.SetRemoteCredentials (ufrag: string) (pwd: string) =
        remoteUfrag <- ufrag
        remotePwd <- pwd

    member _.SetRemoteCandidate (endpoint: IPEndPoint) =
        remoteEndpoint <- Some endpoint

    /// Gather host candidates by binding a UDP socket
    member this.GatherCandidates () =
        this.SetState Gathering

        // Bind a UDP socket on a random port
        let sock = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp)
        sock.Bind(IPEndPoint(IPAddress.Any, 0))
        socket <- Some sock
        let ep = sock.LocalEndPoint :?> IPEndPoint
        localEndpoint <- Some ep

        // Find local addresses for host candidates
        let localAddresses =
            Dns.GetHostAddresses(Dns.GetHostName())
            |> Array.filter (fun a -> a.AddressFamily = AddressFamily.InterNetwork)
            |> Array.filter (fun a -> not (IPAddress.IsLoopback a))

        // If no non-loopback addresses, use 127.0.0.1
        let addrs = if localAddresses.Length = 0 then [| IPAddress.Loopback |] else localAddresses

        for addr in addrs do
            let candidate = {
                Foundation = "1"
                Component = 1
                Transport = "udp"
                Priority = IceCandidate.computePriority 126 65535 1
                Address = addr
                Port = ep.Port
                Type = "host"
                RelatedAddress = None
                RelatedPort = None
            }
            localCandidates.Add candidate
            onCandidateGathered.Trigger candidate

        // Gather server-reflexive candidates via STUN servers
        for stunServer in config.StunServers do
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
                sock.SendTo(buf, 0, len, SocketFlags.None, stunServer) |> ignore

                // Wait for response with timeout
                sock.ReceiveTimeout <- 3000
                let respBuf = Array.zeroCreate<byte> 512
                let mutable ep2: EndPoint = IPEndPoint(IPAddress.Any, 0)
                let received = sock.ReceiveFrom(respBuf, &ep2)
                sock.ReceiveTimeout <- 0

                match StunMessage.parse (ReadOnlySpan(respBuf, 0, received)) with
                | Ok resp ->
                    for attr in resp.Attributes do
                        match attr with
                        | XorMappedAddress xorEp ->
                            let srflxCandidate = {
                                Foundation = "2"
                                Component = 1
                                Transport = "udp"
                                Priority = IceCandidate.computePriority 100 65535 1
                                Address = xorEp.Address
                                Port = xorEp.Port
                                Type = "srflx"
                                RelatedAddress = Some (addrs.[0])
                                RelatedPort = Some ep.Port
                            }
                            localCandidates.Add srflxCandidate
                            onCandidateGathered.Trigger srflxCandidate
                        | _ -> ()
                | Error _ -> ()
            with _ -> ()

        this.SetState Checking

    /// Send a STUN binding request with UseCandidate to the remote endpoint
    member this.SendBindingRequest () =
        match socket, remoteEndpoint with
        | Some sock, Some remote ->
            let txId = Array.zeroCreate<byte> 12
            Random.Shared.NextBytes txId

            // Username: remoteUfrag:localUfrag
            let username = sprintf "%s:%s" remoteUfrag config.LocalUfrag
            let tiebreaker = uint64 (Random.Shared.NextInt64())

            let req = {
                MessageType = StunMessageType.BindingRequest
                TransactionId = txId
                Attributes = [
                    Username username
                    Priority (IceCandidate.computePriority 126 65535 1)
                    IceControlling tiebreaker
                    UseCandidate
                ]
            }
            let buf = Array.zeroCreate<byte> 512
            let len = StunMessage.serialize req (Some remotePwd) (buf.AsSpan())
            try
                sock.SendTo(buf, 0, len, SocketFlags.None, remote) |> ignore
            with _ -> ()
        | _ -> ()

    /// Process an incoming packet. Returns true if it was a STUN packet.
    member this.HandlePacket (data: byte array) (from: IPEndPoint) : bool =
        if StunMessage.isStunPacket (ReadOnlySpan data) then
            match StunMessage.parse (ReadOnlySpan data) with
            | Ok msg ->
                match msg.MessageType with
                | StunMessageType.BindingResponse ->
                    // ICE connectivity check succeeded
                    nominatedEndpoint <- Some from
                    this.SetState Connected
                | StunMessageType.BindingRequest ->
                    // Respond to binding request from remote
                    match StunBinding.parseRequest msg with
                    | Ok req ->
                        let resp = StunBinding.createSuccessResponse msg.TransactionId from (Some "Browser/1.0")
                        let buf = Array.zeroCreate<byte> 512
                        let len = StunMessage.serialize resp (Some config.LocalPwd) (buf.AsSpan())
                        match socket with
                        | Some sock ->
                            try sock.SendTo(buf, 0, len, SocketFlags.None, from) |> ignore
                            with _ -> ()
                        | None -> ()
                        // If we're controlled and receive UseCandidate, the pair is nominated
                        if req.UseCandidate || state = IceState.Checking then
                            nominatedEndpoint <- Some from
                            remoteEndpoint <- Some from
                            this.SetState Connected
                    | Error _ -> ()
                | _ -> ()
            | Error _ -> ()
            true
        else
            false

    /// Send raw data to the nominated endpoint via the ICE socket
    member _.SendData (data: byte array) =
        match socket, nominatedEndpoint with
        | Some sock, Some ep ->
            try sock.SendTo(data, ep) |> ignore
            with _ -> ()
        | _ -> ()

    member _.Close () =
        state <- Closed
        cts.Cancel()
        match socket with
        | Some s -> try s.Close() with _ -> ()
        | None -> ()

    interface IDisposable with
        member this.Dispose() =
            this.Close()
            cts.Dispose()
