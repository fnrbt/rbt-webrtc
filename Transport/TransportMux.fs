namespace Rbt.WebRtc.Transport

open System
open System.Net
open System.Threading
open System.Threading.Tasks
open Rbt.WebRtc
open Rbt.WebRtc.Rtp
open Rbt.WebRtc.Stun
open Rbt.WebRtc.Dtls
open Rbt.WebRtc.Srtp

type PacketType =
    | Stun
    | Dtls
    | Srtp
    | Srtcp
    | Unknown

module PacketClassifier =
    let classify (data: ReadOnlySpan<byte>) : PacketType =
        if data.Length = 0 then Unknown
        else
            let firstByte = data.[0]
            match firstByte with
            | b when b < 2uy -> Stun
            | b when b >= 20uy && b <= 63uy -> Dtls
            | b when b >= 128uy && b <= 191uy ->
                if data.Length >= 2 then
                    let pt = data.[1]
                    if pt >= 200uy && pt <= 207uy then Srtcp
                    else Srtp
                else Unknown
            | _ -> Unknown

type MuxedPacket =
    | StunPacket of data: byte array * endpoint: IPEndPoint
    | DtlsPacket of data: byte array * endpoint: IPEndPoint
    | SrtpPacket of data: byte array * endpoint: IPEndPoint
    | SrtcpPacket of data: byte array * endpoint: IPEndPoint
    | UnknownPacket of data: byte array * endpoint: IPEndPoint

module MuxedPacket =
    let fromUdpPacket (packet: UdpPacket) : MuxedPacket =
        match PacketClassifier.classify (packet.Data.AsSpan()) with
        | Stun -> StunPacket (packet.Data, packet.RemoteEndpoint)
        | Dtls -> DtlsPacket (packet.Data, packet.RemoteEndpoint)
        | Srtp -> SrtpPacket (packet.Data, packet.RemoteEndpoint)
        | Srtcp -> SrtcpPacket (packet.Data, packet.RemoteEndpoint)
        | Unknown -> UnknownPacket (packet.Data, packet.RemoteEndpoint)

type TransportMuxHandler = {
    OnStun: byte array -> IPEndPoint -> Async<byte array option>
    OnDtls: byte array -> IPEndPoint -> Async<unit>
    OnSrtp: byte array -> IPEndPoint -> Async<unit>
    OnSrtcp: byte array -> IPEndPoint -> Async<unit>
}

type TransportMux(transport: UdpTransport, handler: TransportMuxHandler) =
    let mutable running = false
    let cts = new CancellationTokenSource()

    /// Optional TURN client. When set, packets arriving from the TURN
    /// server are run through it: relayed media (Data indications) is
    /// unwrapped and processed as if it came directly from the real peer;
    /// TURN control responses are consumed internally.
    member val TurnClient : Rbt.WebRtc.Turn.TurnClient option = None with get, set

    member this.Start() =
        if not running then
            running <- true
            printfn "[TransportMux] Started, listening on %A" transport.LocalEndpoint

            // Classify + dispatch one packet (already unwrapped if it came
            // via TURN), with `endpoint` being the real peer address.
            let processPacket (data: byte array) (endpoint: IPEndPoint) =
                let muxed =
                    match PacketClassifier.classify (data.AsSpan()) with
                    | Stun -> StunPacket (data, endpoint)
                    | Dtls -> DtlsPacket (data, endpoint)
                    | Srtp -> SrtpPacket (data, endpoint)
                    | Srtcp -> SrtcpPacket (data, endpoint)
                    | Unknown -> UnknownPacket (data, endpoint)
                printfn "[TransportMux] Received %s from %A (%d bytes)"
                    (match muxed with StunPacket _ -> "STUN" | DtlsPacket _ -> "DTLS" | SrtpPacket _ -> "SRTP" | SrtcpPacket _ -> "SRTCP" | _ -> "Unknown")
                    endpoint data.Length
                let task =
                    async {
                        match muxed with
                        | StunPacket (d, ep) ->
                            let! response = handler.OnStun d ep
                            match response with
                            | Some resp ->
                                printfn "[TransportMux] Sending STUN response (%d bytes) to %A" resp.Length ep
                                do! transport.SendAsync(resp, ep, cts.Token) |> Async.AwaitTask
                            | None -> ()
                        | DtlsPacket (d, ep) -> do! handler.OnDtls d ep
                        | SrtpPacket (d, ep) -> do! handler.OnSrtp d ep
                        | SrtcpPacket (d, ep) -> do! handler.OnSrtcp d ep
                        | UnknownPacket _ -> ()
                    }
                Async.Start(task, cts.Token)

            transport.StartReceiveLoop(fun packet ->
                match this.TurnClient with
                | Some turn when packet.RemoteEndpoint.Equals(turn.TurnServer) ->
                    // From the TURN server: either relayed media (process
                    // it as the real peer) or a control response (consumed).
                    match turn.HandleFromTurn(packet.Data) with
                    | Some relayed -> processPacket relayed.Inner relayed.Peer
                    | None -> ()
                | _ ->
                    processPacket packet.Data packet.RemoteEndpoint
            , cts.Token)

    member _.Stop() =
        running <- false
        cts.Cancel()

    member _.SendAsync(data: byte array, endpoint: IPEndPoint) =
        transport.SendAsync(data, endpoint, cts.Token)

    member _.LocalEndpoint = transport.LocalEndpoint

    interface IDisposable with
        member this.Dispose() =
            this.Stop()
            cts.Dispose()

type EndpointSession = {
    Endpoint: IPEndPoint
    IceHandler: IceLiteHandler
    DtlsSession: DtlsSession
    mutable SrtpContext: SrtpContext option
    mutable Verified: bool
    mutable LastActivity: DateTimeOffset
}

module EndpointSession =
    let create endpoint iceHandler dtlsCert =
        {
            Endpoint = endpoint
            IceHandler = iceHandler
            DtlsSession = DtlsSession.create dtlsCert
            SrtpContext = None
            Verified = false
            LastActivity = DateTimeOffset.UtcNow
        }

    let updateActivity session =
        session.LastActivity <- DateTimeOffset.UtcNow

    let setSrtpContext ctx session =
        session.SrtpContext <- Some ctx

type SessionManager() =
    let sessions = System.Collections.Concurrent.ConcurrentDictionary<IPEndPoint, EndpointSession>()
    let sessionsByUfrag = System.Collections.Concurrent.ConcurrentDictionary<string, EndpointSession>()

    member _.AddSession(endpoint: IPEndPoint, session: EndpointSession) =
        sessions.TryAdd(endpoint, session) |> ignore

    member _.GetSession(endpoint: IPEndPoint) =
        match sessions.TryGetValue(endpoint) with
        | true, session -> Some session
        | false, _ -> None

    member _.GetOrCreateSession(endpoint: IPEndPoint, createFn: unit -> EndpointSession) =
        sessions.GetOrAdd(endpoint, fun _ -> createFn())

    member _.RemoveSession(endpoint: IPEndPoint) =
        sessions.TryRemove(endpoint) |> ignore

    member _.RegisterUfrag(ufrag: string, session: EndpointSession) =
        sessionsByUfrag.TryAdd(ufrag, session) |> ignore

    member _.GetSessionByUfrag(ufrag: string) =
        match sessionsByUfrag.TryGetValue(ufrag) with
        | true, session -> Some session
        | false, _ -> None

    member _.GetAllSessions() =
        sessions.Values |> Seq.toList

    member _.CleanupInactiveSessions(maxAge: TimeSpan) =
        let now = DateTimeOffset.UtcNow
        for kvp in sessions do
            if now - kvp.Value.LastActivity > maxAge then
                sessions.TryRemove(kvp.Key) |> ignore
