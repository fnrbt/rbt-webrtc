namespace Rbt.WebRtc.Peer

open System
open System.Net
open System.Threading
open Rbt.WebRtc
open Rbt.WebRtc.Rtp
open Rbt.WebRtc.Stun
open Rbt.WebRtc.Dtls
open Rbt.WebRtc.Srtp
open Rbt.WebRtc.Rtp
open Rbt.WebRtc.Transport
open Rbt.WebRtc.Congestion
open Rbt.WebRtc.Sdp
open Rbt.WebRtc.Sctp

type PeerConnectionState =
    | New
    | Connecting
    | Connected
    | Disconnected
    | Failed
    | Closed

module RtpExt =
    /// Read a one-byte RTP header extension (RFC 5285) value by its negotiated
    /// id, as a UTF-8 string. Used for the RID/MID sdes extensions.
    let readString (header: RtpHeader) (extId: int) : string option =
        match header.ExtensionProfile, header.ExtensionData with
        | Some 0xBEDEus, Some extData ->
            let mutable offset = 0
            let mutable result = None
            while offset < extData.Length && Option.isNone result do
                let b = extData.[offset]
                if b = 0uy then offset <- offset + 1
                else
                    let id = int ((b &&& 0xF0uy) >>> 4)
                    let len = int (b &&& 0x0Fuy) + 1
                    if offset + 1 + len <= extData.Length then
                        if id = extId then
                            result <- Some (System.Text.Encoding.UTF8.GetString(extData, offset + 1, len))
                        offset <- offset + 1 + len
                    else offset <- extData.Length
            result
        | _ -> None

/// A single WebRTC peer connection: ICE-Lite, DTLS-SRTP, SRTP/SRTCP, SCTP
/// DataChannels and the TWCC/GCC downlink estimator — with NO SFU/room
/// knowledge. The host wires callbacks to decide what to do with received media
/// and bandwidth estimates, so the same peer powers both the SFU (route to
/// subscribers) and a 1-1 producer (feed an encoder, drive its bitrate).
type WebRtcPeer(peerId: string, transport: UdpTransport, certificate: DtlsCertificate) =
    let iceHandler = IceLiteHandler.generateCredentials()
    let dtlsInitLock = obj()
    let cts = new CancellationTokenSource()
    let gcc = GccEstimator()
    let twccHistory : (uint16 * float * int) array = Array.zeroCreate 2048

    let mutable state = New
    let mutable dtls : DtlsSession option = None
    let mutable srtp : SrtpContext option = None
    let mutable remoteEndpoint : IPEndPoint option = None
    let mutable remoteFingerprint : DtlsFingerprint option = None
    let mutable sctp : SctpAssociation option = None
    // DataChannel send state: the negotiated DTLS transport, the (first) opened
    // stream id, and a lock so app-thread sends don't interleave with the SCTP
    // receive loop's own writes (DCEP acks, SACKs).
    let mutable dtlsTransport : IDtlsTransport option = None
    let mutable dcStreamId : uint16 option = None
    let dcSendLock = obj()
    let mutable lastActivity = DateTimeOffset.UtcNow
    let mutable ridExtId : int option = None
    let mutable midExtId : int option = None
    let mutable twccExtId : int option = None
    let mutable simulcastOrder : string list = []
    let mutable twccSeq = 0us
    let mutable sendRtpFn : (RtpPacket -> Ssrc -> uint16 -> uint32 -> MediaKind -> unit) option = None
    // Retransmission history for NACK recovery: the last N sent (encrypted) RTP
    // packets, indexed by outbound sequence number. On a real (lossy) network the
    // receiver NACKs missing packets — without resending, a single lost keyframe
    // fragment leaves the decoder stuck (frames never assemble). Generic NACK:
    // resend the original packet verbatim (same SSRC/seq); SRTP replay protection
    // ignores it if already received.
    let nackBufSize = 2048
    let nackPackets : byte[] array = Array.zeroCreate nackBufSize
    let nackSeqs : int array = Array.create nackBufSize -1

    // --- This peer as a PUBLISHER: identity of its own offered m-lines, parsed
    // from its offer in GenerateAnswer. Used to classify inbound packets by the
    // (reliable) SDP mid rather than guessing from the payload type. ---
    let mutable midToKind : Map<string, MediaKind> = Map.empty
    let mutable rtxPayloadTypes : Set<int> = Set.empty

    // --- This peer as a SUBSCRIBER: its recv-only m-lines by kind, and a stable
    // per-source (outbound SSRC) -> recv mid assignment. The SFU rewrites each
    // forwarded packet's mid to one of these so multiple remote sources land on
    // distinct transceivers instead of colliding on the publisher's mid. ---
    let mutable recvAudioMids : string list = []
    let mutable recvVideoMids : string list = []
    let ssrcToMid = System.Collections.Generic.Dictionary<uint32, string>()
    // Fired once, the first time an outbound SSRC is pinned to a recv mid, so the
    // host can tell the subscriber which participant owns that mid (for labelling).
    let mutable onMidAssigned : Ssrc -> string -> unit = fun _ _ -> ()

    /// Pick (and remember) the recv mid this outbound SSRC should carry: the next
    /// free mid in the matching-kind pool. `kind` is authoritative (from the
    /// router source). None when no slot is negotiated yet — caller drops the
    /// packet rather than misrouting it; it resumes once the client's renegotiation
    /// has added the m-line (and a keyframe is requested post-answer).
    let resolveMid (outboundSsrc: Ssrc) (kind: MediaKind) : string option =
        match ssrcToMid.TryGetValue outboundSsrc.Value with
        | true, m -> Some m
        | _ ->
            let pool = if kind = Audio then recvAudioMids else recvVideoMids
            let used = System.Collections.Generic.HashSet<string>(ssrcToMid.Values)
            match pool |> List.tryFind (fun m -> not (used.Contains m)) with
            | Some m -> ssrcToMid.[outboundSsrc.Value] <- m; onMidAssigned outboundSsrc m; Some m
            | None -> None

    /// Encrypt + (optionally) TWCC-tag + MID-rewrite + send one RTP packet to the
    /// peer, with the header rewritten to (ssrc, seq, ts). Bound once SRTP exists.
    let makeSendRtp (srtpCtx: SrtpContext) =
        fun (packet: RtpPacket) (outboundSsrc: Ssrc) (outSeq: uint16) (outTs: uint32) (kind: MediaKind) ->
            match remoteEndpoint with
            | Some ep ->
                let midRewrite =
                    match midExtId, resolveMid outboundSsrc kind with
                    | Some id, Some m -> Some (id, System.Text.Encoding.UTF8.GetBytes m)
                    | _ -> None
                let buffer = Array.zeroCreate<byte> 1500
                let len =
                    match twccExtId with
                    | Some twId ->
                        let twseq = twccSeq
                        let l, tagged =
                            SrtpPacket.rewriteAndEncryptTwcc srtpCtx packet outboundSsrc outSeq outTs twId twseq midRewrite (buffer.AsMemory())
                        if tagged then
                            twccHistory.[int (twseq &&& 2047us)] <- (twseq, float Environment.TickCount64, packet.RawData.Length)
                            twccSeq <- twseq + 1us
                        l
                    | None ->
                        SrtpPacket.rewriteAndEncryptFull srtpCtx packet outboundSsrc outSeq outTs midRewrite (buffer.AsMemory())
                if len > 0 then
                    let wire = buffer.[..len - 1]
                    transport.SendAsync(wire, ep, CancellationToken.None).Wait()
                    // Keep a copy for NACK retransmission (write packet then seq so a
                    // concurrent NACK reader that sees the seq finds the bytes present).
                    let idx = int outSeq &&& (nackBufSize - 1)
                    nackPackets.[idx] <- wire
                    nackSeqs.[idx] <- int outSeq
            | None -> ()

    // --- callbacks the host wires (default no-ops) ---

    /// Received (decrypted) RTP, with its rid/mid header extensions if present.
    member val OnRtpReceived : RtpPacket -> string option -> string option -> Async<unit> =
        (fun _ _ _ -> async { () }) with get, set
    /// DTLS is up; argument is the bound "send an RTP packet to this peer" fn
    /// (packet, outboundSsrc, seq, ts, mediaKind).
    member val OnConnected : (RtpPacket -> Ssrc -> uint16 -> uint32 -> MediaKind -> unit) -> Async<unit> =
        (fun _ -> async { () }) with get, set
    /// New GCC downlink estimate (bps) from this peer's TWCC feedback.
    member val OnBandwidthEstimate : float -> Async<unit> = (fun _ -> async { () }) with get, set
    /// Received REMB from this peer.
    member val OnRemb : RembPacket -> Async<unit> = (fun _ -> async { () }) with get, set
    /// Received PLI (keyframe request) from this peer, carrying the OUTBOUND ssrc
    /// it wants refreshed. In the SFU the host maps it back to the source and
    /// forwards a PLI to that publisher; a 1-1 producer (we are the publisher)
    /// can ignore the ssrc and request an IDR from its local encoder.
    member val OnPli : Ssrc -> Async<unit> = (fun _ -> async { () }) with get, set
    /// A DataChannel was opened by the peer (argument is its label).
    member val OnDataChannelOpen : string -> unit = ignore with get, set
    /// A DataChannel message arrived (data, isBinary).
    member val OnDataChannelMessage : byte array * bool -> unit = (fun _ -> ()) with get, set
    /// (outboundSsrc, mid) the first time a forwarded source is pinned to one of
    /// this peer's recv m-lines. The host resolves the owning participant and
    /// signals it to the subscriber so tiles are labelled correctly.
    member _.OnMidAssigned with get() = onMidAssigned and set v = onMidAssigned <- v

    member _.PeerId = peerId
    member _.LocalUfrag = iceHandler.LocalUfrag
    member _.State = state
    member _.RemoteEndpoint = remoteEndpoint
    member _.LastActivity = lastActivity
    member _.SimulcastOrder = simulcastOrder
    member _.Gcc = gcc
    /// Negotiated transport-wide-cc RTP header-extension id (from the offer),
    /// or None if the peer didn't offer transport-cc. A sender must include a
    /// one-byte 0xBEDE extension element with this id so the per-packet TWCC
    /// sequence number can be stamped (see SrtpPacket.rewriteAndEncryptTwcc).
    member _.TwccExtId = twccExtId

    member _.SetRemoteEndpoint(ep: IPEndPoint) =
        remoteEndpoint <- Some ep
        lastActivity <- DateTimeOffset.UtcNow

    member _.Touch() = lastActivity <- DateTimeOffset.UtcNow

    /// Produce a STUN binding response for a request from this peer.
    member _.RespondToStun(data: byte array, endpoint: IPEndPoint) : byte array option =
        lastActivity <- DateTimeOffset.UtcNow
        match IceLiteHandler.handleBindingRequest iceHandler (data.AsSpan()) endpoint with
        | Result.Ok response -> Some response
        | Result.Error _ -> None

    /// Send (encrypt + tag) an RTP packet to the peer. No-op until connected.
    member _.SendRtp(packet: RtpPacket, ssrc: Ssrc, seq: uint16, ts: uint32, kind: MediaKind) =
        match sendRtpFn with Some f -> f packet ssrc seq ts kind | None -> ()

    /// Publisher-side identity of this peer's offered m-lines (mid -> kind),
    /// and the set of RTX payload types, parsed from its latest offer.
    member _.MidToKind = midToKind
    member _.RtxPayloadTypes = rtxPayloadTypes

    /// True once a DataChannel is open and writable.
    member _.HasDataChannel = Option.isSome dcStreamId && Option.isSome dtlsTransport

    /// Send a message on the (first) open DataChannel. No-op until one exists.
    /// Serialized against the SCTP receive loop's own writes via dcSendLock.
    member _.SendDataChannel(data: byte array, isBinary: bool) =
        match sctp, dtlsTransport, dcStreamId with
        | Some assoc, Some dt, Some sid ->
            let pkt =
                if isBinary then assoc.SendBinary sid data
                else assoc.SendString sid (System.Text.Encoding.UTF8.GetString data)
            lock dcSendLock (fun () -> dt.Send pkt)
        | _ -> ()

    /// SRTCP-encrypt and send RTCP feedback (PLI/NACK/REMB) to this peer.
    member _.SendRtcp(packets: RtcpPacket list) = task {
        if List.isEmpty packets then return false
        else
            match srtp, remoteEndpoint with
            | Some ctx, Some ep when state = Connected ->
                let buffer = Array.zeroCreate<byte> 1500
                let len = SrtcpPacket.encrypt ctx packets (buffer.AsMemory())
                if len > 0 then
                    do! transport.SendAsync(buffer.[..len - 1], ep, CancellationToken.None)
                    return true
                else return false
            | _ -> return false
    }

    /// Drive the DTLS handshake (server role) on incoming DTLS packets, exactly
    /// once, then start SCTP and signal OnConnected. Subsequent packets feed the
    /// running session.
    member this.HandleDtls(data: byte array) =
        lastActivity <- DateTimeOffset.UtcNow
        let sessionToFeed =
            lock dtlsInitLock (fun () ->
                match dtls with
                | Some session -> Some session
                | None when state = New || state = Connecting ->
                    let session =
                        match remoteFingerprint with
                        | Some fp -> DtlsSession.createWithFingerprints certificate [ $"{fp.Algorithm} {fp.Value}" ]
                        | None -> DtlsSession.create certificate
                    dtls <- Some session
                    let sendPacket (pkt: byte array) =
                        match remoteEndpoint with
                        | Some ep -> transport.SendAsync(pkt, ep, CancellationToken.None).Wait()
                        | None -> ()
                    state <- Connecting
                    Async.Start(async {
                        let! result = DtlsSession.startServerHandshake session sendPacket CancellationToken.None |> Async.AwaitTask
                        match result with
                        | Result.Ok keys ->
                            let srtpCtx = SrtpContext.create keys true
                            srtp <- Some srtpCtx
                            state <- Connected
                            let send = makeSendRtp srtpCtx
                            sendRtpFn <- Some send
                            WebRtcLog.info $"DTLS handshake completed for {peerId}"

                            // SCTP/DataChannel receive loop on the DTLS transport.
                            // Surfaces opens/messages via callbacks (no echo); the
                            // host wires them (e.g. input in, cursor out).
                            match session.DtlsTransport with
                            | Some dt ->
                                let assoc = SctpAssociation(5000us, 5000us)
                                sctp <- Some assoc
                                dtlsTransport <- Some dt
                                let dtSend (pkt: byte array) = lock dcSendLock (fun () -> dt.Send pkt)
                                Async.Start(async {
                                    let buf = Array.zeroCreate<byte> 65536
                                    let mutable running = true
                                    while running && not cts.IsCancellationRequested do
                                        try
                                            let received = dt.Receive(buf, 0, buf.Length, 1000)
                                            if received > 0 then
                                                match assoc.HandlePacket(System.ReadOnlySpan(buf, 0, received)) with
                                                | Some resp -> dtSend resp
                                                | None -> ()
                                                let mutable ev = Unchecked.defaultof<SctpEvent>
                                                while assoc.Events.TryDequeue(&ev) do
                                                    match ev with
                                                    | DataChannelOpened(streamId, label, _) ->
                                                        WebRtcLog.info $"DataChannel opened: stream={streamId} label={label}"
                                                        if Option.isNone dcStreamId then dcStreamId <- Some streamId
                                                        dtSend (assoc.SendDcep streamId [| DcepType.DATA_CHANNEL_ACK |])
                                                        this.OnDataChannelOpen label
                                                    | DataChannelMessage(streamId, dcData, isBinary) ->
                                                        this.OnDataChannelMessage(dcData, isBinary)
                                                    | _ -> ()
                                        with
                                        | :? ObjectDisposedException -> running <- false
                                        | _ -> ()
                                })
                            | None -> ()

                            do! this.OnConnected send
                        | Result.Error e ->
                            state <- Failed
                            WebRtcLog.error $"DTLS handshake failed for {peerId}: {e}"
                    })
                    Some session
                | None -> None)
        match sessionToFeed with
        | Some session -> DtlsSession.handleIncomingPacket session data
        | None -> ()

    /// Decrypt an SRTP packet and hand it (with rid/mid) to OnRtpReceived.
    member this.HandleSrtp(data: byte array) = async {
        if state = Connected then
            lastActivity <- DateTimeOffset.UtcNow
            match srtp with
            | Some ctx ->
                let buffer = Array.copy data
                match SrtpPacket.decrypt ctx (buffer.AsMemory()) with
                | Result.Ok rtpPacket ->
                    let rid = ridExtId |> Option.bind (RtpExt.readString rtpPacket.Header)
                    let mid = midExtId |> Option.bind (RtpExt.readString rtpPacket.Header)
                    do! this.OnRtpReceived rtpPacket rid mid
                | Result.Error _ -> ()
            | None -> ()
    }

    /// Decrypt SRTCP; route REMB and TWCC feedback (the latter through GCC).
    member this.HandleSrtcp(data: byte array) = async {
        if state = Connected then
            lastActivity <- DateTimeOffset.UtcNow
            match srtp with
            | Some ctx ->
                let buffer = Array.copy data
                match SrtcpPacket.decrypt ctx (buffer.AsMemory()) with
                | Result.Ok packets ->
                    for packet in packets do
                        match packet with
                        | Nack nack ->
                            // Resend each requested packet from the send history.
                            match remoteEndpoint with
                            | Some ep ->
                                for seq in RtcpParser.expandNackItems nack.Items do
                                    let idx = int seq &&& (nackBufSize - 1)
                                    if nackSeqs.[idx] = int seq then
                                        let pkt = nackPackets.[idx]
                                        if not (isNull pkt) then
                                            try do! transport.SendAsync(pkt, ep, CancellationToken.None) |> Async.AwaitTask
                                            with _ -> ()
                            | None -> ()
                        | Remb remb -> do! this.OnRemb remb
                        | Pli pli -> do! this.OnPli pli.MediaSsrc
                        | Twcc fb ->
                            let acked =
                                fb.Arrivals
                                |> List.choose (fun (twseq, arrTicks) ->
                                    let s, sm, sz = twccHistory.[int (twseq &&& 2047us)]
                                    if s = twseq && sz > 0 then
                                        Some { SendMs = sm; ArrivalMs = float arrTicks / 4.0; SizeBytes = sz }
                                    else None)
                            if not (List.isEmpty acked) then
                                let est = gcc.OnAcked acked
                                do! this.OnBandwidthEstimate est
                                WebRtcLog.debug $"TWCC {peerId}: {List.length acked} acked, estimate {int (est / 1000.0)} kbps, usage {gcc.Usage}"
                        | _ -> ()
                | Result.Error _ -> ()
            | None -> ()
    }

    /// Parse the offer, learn the negotiated header-extension ids + simulcast
    /// order, and produce the SDP answer (ICE-Lite, passive DTLS).
    member _.GenerateAnswer
        (offerSdp: string, serverIp: string, serverPort: int,
         extraHostCandidates: (string * int) list,
         turnClient: Rbt.WebRtc.Turn.TurnClient option) : string =
        let offer = Rbt.WebRtc.Sdp.SdpCodec.parse offerSdp
        let extmapId (urn: string) =
            offer.MediaSections
            |> List.collect (fun m -> m.Extmaps)
            |> List.tryPick (fun (id, uri) -> if uri.Contains(urn) then Some id else None)
        ridExtId <- extmapId "urn:ietf:params:rtp-hdrext:sdes:rtp-stream-id"
        midExtId <- extmapId "urn:ietf:params:rtp-hdrext:sdes:mid"
        twccExtId <- extmapId "transport-wide-cc-extensions"
        simulcastOrder <-
            offer.MediaSections |> List.collect (fun m -> m.SimulcastRids) |> List.distinct

        // Publisher identity: mid -> kind for each of this peer's own m-lines, so
        // inbound packets are classified by their SDP mid (reliable) rather than
        // by payload type (a stream's first packet can be CN/DTMF/RTX). Also the
        // set of RTX payload types, so retransmission packets aren't registered as
        // phantom media sources.
        midToKind <-
            offer.MediaSections
            |> List.choose (fun m -> m.Mid |> Option.map (fun mid -> mid, m.Kind))
            |> Map.ofList
        rtxPayloadTypes <-
            offer.MediaSections
            |> List.collect (fun m ->
                m.RtpMaps |> Map.toList
                |> List.choose (fun (pt, (codec, _)) -> if codec.ToLowerInvariant() = "rtx" then Some pt else None))
            |> Set.ofList

        // Subscriber identity: this peer's recv-only m-lines, by kind. Forwarded
        // sources are pinned to these mids (recomputed each (re)offer).
        let recvMidsOf kind =
            offer.MediaSections
            |> List.filter (fun m -> m.Kind = kind && m.Direction = Some "recvonly")
            |> List.choose (fun m -> m.Mid)
        recvAudioMids <- recvMidsOf Audio
        recvVideoMids <- recvMidsOf Video

        match Rbt.WebRtc.Sdp.SdpCodec.getFingerprint offer with
        | Some fp -> remoteFingerprint <- Some fp
        | None -> ()

        let localIce = { Ufrag = iceHandler.LocalUfrag; Pwd = iceHandler.LocalPwd }
        let fingerprint : DtlsFingerprint =
            { Algorithm = "sha-256"; Value = certificate.Fingerprint.Replace("sha-256 ", "") }
        let relayAddr =
            match turnClient with
            | Some tc ->
                let peerIps = Rbt.WebRtc.Sdp.SdpCodec.candidateIpsFromRaw offerSdp
                if not (List.isEmpty peerIps) then tc.PermitPeers peerIps
                match tc.RelayedAddress with
                | Some ep -> Some (ep.Address.ToString(), ep.Port)
                | None -> None
            | None -> None
        Rbt.WebRtc.Sdp.SdpCodec.generateAnswer offer localIce fingerprint serverIp serverPort extraHostCandidates relayAddr

    /// Tear down: stop the SCTP loop and close DTLS.
    member _.Close() =
        cts.Cancel()
        match dtls with Some s -> (try DtlsSession.close s with _ -> ()) | None -> ()
        state <- Closed
        cts.Dispose()
