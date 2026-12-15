namespace Rbt.WebRtc.Peer

open System
open System.Collections.Concurrent
open System.Collections.Generic
open System.Net
open System.Text
open System.Threading
open System.Threading.Tasks
open Rbt.WebRtc
open Rbt.WebRtc.Rtp
open Rbt.WebRtc.Stun
open Rbt.WebRtc.Turn
open Rbt.WebRtc.Ice
open Rbt.WebRtc.Dtls
open Rbt.WebRtc.Srtp
open Rbt.WebRtc.Sctp
open Rbt.WebRtc.Sdp
open Rbt.WebRtc.Congestion
open Rbt.WebRtc.Transport

/// ICE gathering state following W3C RTCIceGatheringState.
type IceGatheringState =
    | New
    | Gathering
    | Complete

/// Configuration options for `BidirectionalPeer`.
type BidirectionalPeerConfig = {
    StunServers: IPEndPoint list
    TurnServers: TurnServerConfig list
    Certificate: DtlsCertificate option
    IncludeLoopback: bool
    EnableIPv6: bool
    InitialIceRole: IceRole
    IceTieBreaker: uint64 option
    IceCheckIntervalMs: int
    IceConsentIntervalMs: int
    MediaPacerConfig: MediaPacerConfig option
    VideoJitterConfig: JitterBufferConfig option
    AudioJitterConfig: JitterBufferConfig option
    RtcpIntervalMs: int
    FeedbackIntervalMs: int
    PacerIntervalMs: int
    SctpTickIntervalMs: int
    JitterPollIntervalMs: int
}

module BidirectionalPeerConfig =
    let defaultConfig = {
        StunServers = []
        TurnServers = []
        Certificate = None
        IncludeLoopback = false
        EnableIPv6 = true
        InitialIceRole = Controlling
        IceTieBreaker = None
        IceCheckIntervalMs = 50
        IceConsentIntervalMs = 5000
        MediaPacerConfig = None
        VideoJitterConfig = None
        AudioJitterConfig = None
        RtcpIntervalMs = 200
        FeedbackIntervalMs = 25
        PacerIntervalMs = 5
        SctpTickIntervalMs = 15
        JitterPollIntervalMs = 10
    }

    let loopbackConfig = {
        defaultConfig with
            IncludeLoopback = true
            EnableIPv6 = false
            IceCheckIntervalMs = 20
            IceConsentIntervalMs = 500
    }

type private PendingDataChannel = {
    DcId: uint16
    Label: string
    Options: DataChannelOptions
}

type private RxStreamPipeline = {
    Ssrc: Ssrc
    Mid: string
    Kind: MediaKind
    Codec: Codec
    Jitter: JitterBuffer
    H264Depkt: H264Depacketizer option
    Vp8Depkt: Vp8Depacketizer option
}

module private BidirectionalHelpers =
    let isHexFingerprintValid (fp: DtlsFingerprint) =
        fp.Algorithm.Equals("sha-256", StringComparison.OrdinalIgnoreCase)
        && not (String.IsNullOrWhiteSpace fp.Value)

    let formatFingerprint (fp: DtlsFingerprint) =
        $"{fp.Algorithm.ToLowerInvariant()} {fp.Value.Trim().ToUpperInvariant()}"

    let toSdpCandidate (c: IceCandidate) : SdpCandidate option =
        SdpCodec.tryParseCandidate (IceCandidate.toSdpString c)

    let patchSdpWithIce
        (ice: IceCredentials)
        (candidates: IceCandidate list)
        (sdpText: string)
        : string =
        let parsed = SdpCodec.parse sdpText
        let sdpCands = candidates |> List.choose toSdpCandidate
        let patchedSections =
            parsed.MediaSections
            |> List.map (fun m ->
                if m.Port = 0 then m
                else
                    {
                        m with
                            IceUfrag = Some ice.Ufrag
                            IcePwd = Some ice.Pwd
                            Candidates = sdpCands
                    })
        let patched = {
            parsed with
                IceUfrag = Some ice.Ufrag
                IcePwd = Some ice.Pwd
                MediaSections = patchedSections
        }
        SdpCodec.serialize patched

    let buildOneByteExtensionData
        (midExt: (int * string) option)
        (twccExtId: int option)
        : byte array option =
        let buf = ResizeArray<byte>()
        match midExt with
        | Some (id, mid) when id >= 1 && id <= 14 && not (String.IsNullOrEmpty mid) ->
            let bytes = Encoding.UTF8.GetBytes(mid)
            if bytes.Length >= 1 && bytes.Length <= 16 then
                buf.Add(byte ((id <<< 4) ||| (bytes.Length - 1)))
                buf.AddRange(bytes)
        | _ -> ()

        match twccExtId with
        | Some id when id >= 1 && id <= 14 ->
            buf.Add(byte ((id <<< 4) ||| 1))
            buf.Add(0uy)
            buf.Add(0uy)
        | _ -> ()

        if buf.Count = 0 then None
        else
            while buf.Count % 4 <> 0 do
                buf.Add(0uy)
            Some (buf.ToArray())

    let createRtpWithExtensions
        (pt: PayloadType)
        (ssrc: Ssrc)
        (seq: uint16)
        (timestamp: uint32)
        (marker: bool)
        (midExt: (int * string) option)
        (twccExtId: int option)
        (payload: byte array)
        : RtpPacket =
        let extData = buildOneByteExtensionData midExt twccExtId
        let header : RtpHeader = {
            Version = 2uy
            Padding = false
            Extension = Option.isSome extData
            CsrcCount = 0uy
            Marker = marker
            PayloadType = pt
            SequenceNumber = seq
            Timestamp = timestamp
            Ssrc = ssrc
            Csrcs = [||]
            ExtensionProfile = if Option.isSome extData then Some 0xBEDEus else None
            ExtensionData = extData
        }
        let hdrBuf = Array.zeroCreate<byte> 128
        let hdrLen = RtpHeader.serialize header (hdrBuf.AsSpan())
        let raw = Array.zeroCreate<byte> (hdrLen + payload.Length)
        Array.blit hdrBuf 0 raw 0 hdrLen
        Array.blit payload 0 raw hdrLen payload.Length
        {
            Header = header
            Payload = ReadOnlyMemory(raw, hdrLen, payload.Length)
            RawData = ReadOnlyMemory(raw)
        }

    let readOneByteExtensionBytes (header: RtpHeader) (extId: int) : byte array option =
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
                            result <- Some extData.[offset + 1 .. offset + len]
                        offset <- offset + 1 + len
                    else offset <- extData.Length
            result
        | _ -> None

    let codecFromName (name: string) (pt: int) : Codec =
        match name.Trim().ToUpperInvariant() with
        | "VP8" -> Codec.VP8
        | "VP9" -> Codec.VP9
        | "H264" -> Codec.H264
        | "OPUS" -> Codec.Opus
        | _ -> Codec.fromPayloadType pt

    let codecMatches (codec: Codec) (cap: CodecCapability) : bool =
        let n = cap.Name.Trim().ToUpperInvariant()
        match codec with
        | Codec.H264 -> n = "H264"
        | Codec.VP8 -> n = "VP8"
        | Codec.VP9 -> n = "VP9"
        | Codec.Opus -> n = "OPUS"
        | Codec.Unknown pt -> cap.PayloadType = pt

/// Full bidirectional WebRTC PeerConnection unifying:
/// - `IceAgent` (RFC 8445 full ICE, STUN, TURN, trickle ICE, ICE restart)
/// - `DtlsSession` (`Rbt.Tls 0.2.0`, auto Client/Server via `a=setup:`, strict fingerprint verification)
/// - `JsepSession` (transceiver-driven Offer/Answer/Renegotiation/Rollback)
/// - `SctpAssociation` (DCEP, fragmentation, RTO retransmit, PR-SCTP, RE-CONFIG, pre-negotiated, BufferedAmount)
/// - `MediaPacer` + `H264Packetizer`/`Vp8Packetizer`/`OpusPacketizer`
/// - `JitterBuffer` + `H264Depacketizer`/`Vp8Depacketizer` + `RtcpFeedbackEngine` (SR/RR/NACK/PLI/FIR/TWCC + `GetStats`)
type BidirectionalPeer(?config: BidirectionalPeerConfig) as this =
    let cfg = defaultArg config BidirectionalPeerConfig.defaultConfig
    let cert = cfg.Certificate |> Option.defaultWith DtlsCertificate.generateSelfSigned
    let localFingerprint : DtlsFingerprint = {
        Algorithm = "sha-256"
        Value = cert.Fingerprint.Replace("sha-256 ", "").Trim().ToUpperInvariant()
    }

    let iceConfig : IceAgentConfig = {
        IceAgentConfig.forRole cfg.InitialIceRole with
            StunServers = cfg.StunServers
            TurnServers = cfg.TurnServers
            TieBreaker = cfg.IceTieBreaker
            IncludeLoopback = cfg.IncludeLoopback
            EnableIPv6 = cfg.EnableIPv6
            CheckIntervalMs = cfg.IceCheckIntervalMs
            ConsentIntervalMs = cfg.IceConsentIntervalMs
            AutoReceive = true
    }

    let iceAgent = new IceAgent(iceConfig)
    let jsepConfig = {
        JsepConfig.createDefault localFingerprint with
            IceCredentials = Some { Ufrag = iceAgent.LocalUfrag; Pwd = iceAgent.LocalPwd }
    }
    let jsep = JsepSession(jsepConfig)
    let rtcpEngine = RtcpFeedbackEngine()
    let gcc = GccEstimator()
    let pacerCfg = cfg.MediaPacerConfig |> Option.defaultValue MediaPacerConfig.defaultConfig
    let mediaPacer = MediaPacer(pacerCfg, gcc)

    let cts = new CancellationTokenSource()
    let stateLock = obj()
    let dtlsLock = obj()
    let sctpLock = obj()
    let pacerSendLock = obj()
    let rxLock = obj()
    let txSeqLock = obj()

    let mutable disposed = false
    let mutable closed = false
    let mutable connState = PeerConnectionState.New
    let mutable iceState = iceAgent.State
    let mutable iceGatheringState = IceGatheringState.New
    let mutable signalingState = jsep.SignalingState

    let mutable iceGatheredOnce = false
    let mutable iceRestartPending = false

    // DTLS / SRTP state
    let mutable dtlsSession = DtlsSession.create cert
    let mutable dtlsRole : DtlsRole option = None
    let mutable dtlsStarted = false
    let mutable dtlsConnected = false
    let mutable dtlsFailed = false
    let mutable remoteFingerprint : DtlsFingerprint option = None
    let mutable srtp : SrtpContext option = None
    let mutable dtlsTransport : IDtlsTransport option = None

    // SCTP / DataChannel state
    let mutable sctp : SctpAssociation option = None
    let mutable sctpEstablishedNotified = false
    let pendingDataChannels = ResizeArray<PendingDataChannel>()
    let locallyCreatedStreams = HashSet<uint16>()
    let dcToStream = ConcurrentDictionary<uint16, uint16>()
    let streamToDc = ConcurrentDictionary<uint16, uint16>()
    let dcStatsState = ConcurrentDictionary<uint16, DataChannelStats>()
    let mutable nextPendingEvenDcId = 0us
    let mutable nextPendingOddDcId = 1us

    // Negotiated RTP extension IDs & codecs
    let mutable midExtId : int option = Some 1
    let mutable twccExtId : int option = Some 3
    let mutable rtxPayloadTypes = Set.empty<int>
    let vp8PicIds = Dictionary<string, uint16>()
    let localFeedbackSsrc = Ssrc.Create(uint32 (Random.Shared.Next(1, Int32.MaxValue)))
    let mutable fallbackTxSsrc = 500001u
    let rxPipelines = Dictionary<uint32, RxStreamPipeline>()
    let notifiedTracks = HashSet<string>()
    let lastLocalCandidatesAdded = HashSet<string>()

    // Background timers
    let mutable pacerTimer : Timer option = None
    let mutable jitterTimer : Timer option = None
    let mutable feedbackTimer : Timer option = None
    let mutable rtcpTimer : Timer option = None
    let mutable sctpTimer : Timer option = None

    let nowMs () = float Environment.TickCount64

    let safeInvoke (fn: 'a -> unit) (arg: 'a) =
        try fn arg
        with _ -> ()

    let computeConnectionState () : PeerConnectionState =
        if closed then PeerConnectionState.Closed
        elif iceState = IceState.Failed || dtlsFailed then PeerConnectionState.Failed
        elif iceState = IceState.Connected && dtlsConnected then PeerConnectionState.Connected
        elif iceState = IceState.Checking || iceState = IceState.Connected || dtlsStarted then PeerConnectionState.Connecting
        else PeerConnectionState.New

    let updateConnectionState () =
        let changed =
            lock stateLock (fun () ->
                let next = computeConnectionState ()
                if next <> connState then
                    connState <- next
                    Some next
                else None)
        match changed with
        | Some s -> safeInvoke this.OnConnectionStateChange s
        | None -> ()

    let updateSignalingState () =
        let changed =
            lock stateLock (fun () ->
                let next = jsep.SignalingState
                if next <> signalingState then
                    signalingState <- next
                    Some next
                else None)
        match changed with
        | Some s -> safeInvoke this.OnSignalingStateChange s
        | None -> ()

    let updateIceGatheringState (next: IceGatheringState) =
        let changed =
            lock stateLock (fun () ->
                if next <> iceGatheringState then
                    iceGatheringState <- next
                    Some next
                else None)
        match changed with
        | Some s -> safeInvoke this.OnIceGatheringStateChange s
        | None -> ()

    let primaryBundleMid () =
        jsep.Transceivers
        |> List.tryPick (fun t -> if not t.Stopped then t.Mid else None)
        |> Option.orElse jsep.DataChannelMid
        |> Option.defaultValue "0"

    let syncLocalCandidatesToJsep () =
        for c in iceAgent.LocalCandidates do
            match BidirectionalHelpers.toSdpCandidate c with
            | Some sc ->
                if lastLocalCandidatesAdded.Add(sc.Raw) then
                    jsep.AddLocalCandidate sc
            | None -> ()

    let ensureIceGathered () =
        if not iceGatheredOnce || iceAgent.State = IceState.New then
            iceGatheredOnce <- true
            updateIceGatheringState IceGatheringState.Gathering
            iceAgent.GatherCandidates()
            syncLocalCandidatesToJsep ()
            jsep.SetEndOfCandidates true
            updateIceGatheringState IceGatheringState.Complete

    let sendSrtcp (packets: RtcpPacket list) =
        if not (List.isEmpty packets) then
            match srtp with
            | Some ctx ->
                let buf = Array.zeroCreate<byte> 1500
                let len = SrtcpPacket.encrypt ctx packets (buf.AsMemory())
                if len > 0 then
                    iceAgent.SendData buf.[..len - 1]
            | None -> ()

    let drainPacer () =
        if not closed then
            match srtp with
            | Some ctx ->
                lock pacerSendLock (fun () ->
                    let paced = mediaPacer.Drain(nowMs ())
                    if not (List.isEmpty paced) then
                        let buf = Array.zeroCreate<byte> 2048
                        for item in paced do
                            let len = SrtpPacket.encrypt ctx item.Packet (buf.AsMemory())
                            if len > 0 then
                                iceAgent.SendData buf.[..len - 1]
                                let kind =
                                    match Codec.fromPayloadType (int item.Packet.Header.PayloadType.Value) with
                                    | Codec.Opus -> Audio
                                    | _ -> Video
                                rtcpEngine.OnOutboundRtp(
                                    item.Packet.Header.Ssrc,
                                    item.Packet.Header.Timestamp,
                                    item.Packet.Payload.Length,
                                    kind = kind,
                                    isRetransmit = item.IsRetransmit,
                                    targetBitrateBps = mediaPacer.TargetBitrateBps
                                ))
            | None -> ()

    let resolveMidForOutboundSsrc (ssrc: uint32) : string =
        jsep.Transceivers
        |> List.tryFind (fun t -> t.Ssrc = Some ssrc || t.RtxSsrc = Some ssrc)
        |> Option.bind (fun t -> t.Mid)
        |> Option.defaultValue "0"

    let resolveInboundMidAndKind (pkt: RtpPacket) : string * MediaKind * Codec =
        let pt = int pkt.Header.PayloadType.Value
        let extMid =
            midExtId
            |> Option.bind (fun id -> RtpExt.readString pkt.Header id)
        let transceivers = jsep.Transceivers
        let matchedByMid =
            extMid
            |> Option.bind (fun m -> transceivers |> List.tryFind (fun t -> t.Mid = Some m))
        let matchedBySsrc =
            matchedByMid
            |> Option.orElseWith (fun () ->
                transceivers |> List.tryFind (fun t -> t.Ssrc = Some pkt.Header.Ssrc.Value || t.RtxSsrc = Some pkt.Header.Ssrc.Value))
        let matchedByPt =
            matchedBySsrc
            |> Option.orElseWith (fun () ->
                transceivers
                |> List.tryFind (fun t ->
                    not t.Stopped &&
                    t.NegotiatedCodecs |> List.exists (fun c -> c.PayloadType = pt)))
        let matchedByKind =
            let guessedCodec = Codec.fromPayloadType pt
            let guessedKind = if guessedCodec = Codec.Opus then Audio else Video
            matchedByPt
            |> Option.orElseWith (fun () ->
                transceivers |> List.tryFind (fun t -> not t.Stopped && t.Kind = guessedKind))

        match matchedByKind with
        | Some t ->
            let mid = extMid |> Option.orElse t.Mid |> Option.defaultValue "0"
            let codec =
                t.NegotiatedCodecs
                |> List.tryFind (fun c -> c.PayloadType = pt)
                |> Option.map (fun c -> BidirectionalHelpers.codecFromName c.Name pt)
                |> Option.defaultWith (fun () -> Codec.fromPayloadType pt)
            (mid, t.Kind, codec)
        | None ->
            let codec = Codec.fromPayloadType pt
            let kind = if codec = Codec.Opus then Audio else Video
            (extMid |> Option.defaultValue "0", kind, codec)

    let getOrCreateRxPipeline (pkt: RtpPacket) : RxStreamPipeline =
        let ssrc = pkt.Header.Ssrc
        lock rxLock (fun () ->
            match rxPipelines.TryGetValue(ssrc.Value) with
            | true, pipe -> pipe
            | false, _ ->
                let mid, kind, codec = resolveInboundMidAndKind pkt
                let jbCfg =
                    if kind = Audio then
                        let baseCfg = cfg.AudioJitterConfig |> Option.defaultValue JitterBufferConfig.defaultAudio
                        { baseCfg with Codec = Some codec }
                    else
                        let baseCfg = cfg.VideoJitterConfig |> Option.defaultValue JitterBufferConfig.defaultVideo
                        { baseCfg with Codec = Some codec }
                let pipe = {
                    Ssrc = ssrc
                    Mid = mid
                    Kind = kind
                    Codec = codec
                    Jitter = JitterBuffer(jbCfg)
                    H264Depkt = if kind = Video && codec = Codec.H264 then Some (H264Depacketizer()) else None
                    Vp8Depkt = if kind = Video && codec = Codec.VP8 then Some (Vp8Depacketizer()) else None
                }
                rxPipelines.[ssrc.Value] <- pipe
                pipe)

    let processJitterOutputs (pipe: RxStreamPipeline) (outputs: JitterOutput list) =
        for out in outputs do
            match out with
            | FrameReady frame ->
                match pipe.Codec with
                | Codec.H264 ->
                    match pipe.H264Depkt with
                    | Some depkt ->
                        let mutable assembled : byte array option = None
                        for p in frame.Packets do
                            match depkt.HandlePacket(p.Payload.ToArray(), p.Header.SequenceNumber, p.Header.Timestamp, p.Header.Marker) with
                            | Some data -> assembled <- Some data
                            | None -> ()
                        match assembled with
                        | Some annexB ->
                            rtcpEngine.OnInboundFrameDecoded(pipe.Ssrc, frame.IsKeyframe)
                            safeInvoke this.OnVideoFrame (pipe.Mid, Codec.H264, annexB, frame.Timestamp, frame.IsKeyframe)
                        | None -> ()
                    | None -> ()
                | Codec.VP8 ->
                    match pipe.Vp8Depkt with
                    | Some depkt ->
                        let mutable assembled : Vp8Frame option = None
                        for p in frame.Packets do
                            match depkt.HandlePacket(p.Payload.Span, p.Header.SequenceNumber, p.Header.Timestamp, p.Header.Marker) with
                            | Some f -> assembled <- Some f
                            | None -> ()
                        match assembled with
                        | Some vf ->
                            rtcpEngine.OnInboundFrameDecoded(pipe.Ssrc, vf.IsKeyframe)
                            safeInvoke this.OnVideoFrame (pipe.Mid, Codec.VP8, vf.Data, vf.Timestamp, vf.IsKeyframe)
                        | None -> ()
                    | None -> ()
                | other ->
                    // Fallback: emit concatenated payload for unknown/VP9 video codecs
                    let combined =
                        frame.Packets
                        |> List.map (fun p -> p.Payload.ToArray())
                        |> Array.concat
                    rtcpEngine.OnInboundFrameDecoded(pipe.Ssrc, frame.IsKeyframe)
                    safeInvoke this.OnVideoFrame (pipe.Mid, other, combined, frame.Timestamp, frame.IsKeyframe)
            | PacketReady pkt ->
                rtcpEngine.OnInboundFrameDecoded(pipe.Ssrc, false)
                safeInvoke this.OnAudioFrame (pipe.Mid, pkt.Payload.ToArray(), pkt.Header.Timestamp)
            | PacketLost (seq, ts) ->
                safeInvoke this.OnAudioPacketLost (pipe.Mid, seq, ts)
            | NeedsPli _ ->
                let pli = rtcpEngine.CreatePli(localFeedbackSsrc, pipe.Ssrc)
                sendSrtcp [ Pli pli ]

    let pollAllJitterBuffers () =
        if not closed then
            let pipes = lock rxLock (fun () -> Seq.toList rxPipelines.Values)
            let t = nowMs ()
            for p in pipes do
                let outputs = lock p (fun () -> p.Jitter.Poll(t))
                if not (List.isEmpty outputs) then
                    processJitterOutputs p outputs

    let updateDataChannelStats (dcId: uint16) (labelOpt: string option) (stateStr: string option) (sentMsgDelta: uint64) (sentBytesDelta: uint64) (recvMsgDelta: uint64) (recvBytesDelta: uint64) =
        let updated =
            dcStatsState.AddOrUpdate(
                dcId,
                (fun _ ->
                    {
                        Id = $"data-channel-{dcId}"
                        TimestampMs = nowMs ()
                        Label = defaultArg labelOpt ""
                        DataChannelIdentifier = int dcId
                        State = defaultArg stateStr "open"
                        MessagesSent = sentMsgDelta
                        BytesSent = sentBytesDelta
                        MessagesReceived = recvMsgDelta
                        BytesReceived = recvBytesDelta
                    }),
                (fun _ prev ->
                    {
                        prev with
                            TimestampMs = nowMs ()
                            Label = defaultArg labelOpt prev.Label
                            State = defaultArg stateStr prev.State
                            MessagesSent = prev.MessagesSent + sentMsgDelta
                            BytesSent = prev.BytesSent + sentBytesDelta
                            MessagesReceived = prev.MessagesReceived + recvMsgDelta
                            BytesReceived = prev.BytesReceived + recvBytesDelta
                    }))
        rtcpEngine.UpdateDataChannelStats(updated)

    let resolveDcIdForStream (streamId: uint16) : uint16 =
        match streamToDc.TryGetValue(streamId) with
        | true, dcId -> dcId
        | false, _ ->
            // Remote-initiated stream: prefer streamId if unused as an alias for a different stream
            let conflict =
                match dcToStream.TryGetValue(streamId) with
                | true, mapped when mapped <> streamId -> true
                | _ -> false
            let dcId =
                if not conflict then streamId
                else
                    let mutable candidate = streamId + 1000us
                    while dcToStream.ContainsKey(candidate) || streamToDc.Values |> Seq.contains candidate do
                        candidate <- candidate + 1us
                    candidate
            dcToStream.TryAdd(dcId, streamId) |> ignore
            streamToDc.TryAdd(streamId, dcId) |> ignore
            dcId

    let sendDtlsPackets (dt: IDtlsTransport) (pkts: byte array list) =
        for pkt in pkts do
            if pkt.Length > 0 then
                dt.Send pkt

    let drainSctpEvents (assoc: SctpAssociation) (dt: IDtlsTransport) =
        let mutable ev = Unchecked.defaultof<SctpEvent>
        while assoc.Events.TryDequeue(&ev) do
            match ev with
            | SctpEstablishedEvent ->
                sctpEstablishedNotified <- true
            | DataChannelOpened(streamId, label, protocol) ->
                let dcId = resolveDcIdForStream streamId
                let isLocal = lock sctpLock (fun () -> locallyCreatedStreams.Contains(streamId))
                if not isLocal then
                    let ackPkt = lock sctpLock (fun () -> assoc.SendDcep streamId [| DcepType.DATA_CHANNEL_ACK |])
                    sendDtlsPackets dt [ ackPkt ]
                updateDataChannelStats dcId (Some label) (Some "open") 0UL 0UL 0UL 0UL
                safeInvoke this.OnDataChannelOpen (dcId, label, protocol)
            | DataChannelMessage(streamId, dcData, isBinary) ->
                let dcId = resolveDcIdForStream streamId
                updateDataChannelStats dcId None None 0UL 0UL 1UL (uint64 dcData.Length)
                safeInvoke this.OnDataChannelMessage (dcId, dcData, isBinary)
            | DataChannelClosed streamId ->
                let dcId = resolveDcIdForStream streamId
                updateDataChannelStats dcId None (Some "closed") 0UL 0UL 0UL 0UL
                safeInvoke this.OnDataChannelClose dcId

    let flushPendingDataChannels (assoc: SctpAssociation) (dt: IDtlsTransport) =
        let toOpen, toSendPkts =
            lock sctpLock (fun () ->
                assoc.Tick(Environment.TickCount64) |> ignore
                let items = List.ofSeq pendingDataChannels
                pendingDataChannels.Clear()
                let pkts = ResizeArray<byte array>()
                let openedEvents = ResizeArray<uint16 * string * string>()
                for item in items do
                    let sid, pktOpt = assoc.CreateDataChannelWithOptions(item.Label, item.Options)
                    locallyCreatedStreams.Add(sid) |> ignore
                    dcToStream.[item.DcId] <- sid
                    streamToDc.[sid] <- item.DcId
                    match pktOpt with
                    | Some p -> pkts.Add(p)
                    | None -> ()
                    if item.Options.Negotiated then
                        openedEvents.Add((item.DcId, item.Label, item.Options.Protocol))
                List.ofSeq openedEvents, List.ofSeq pkts)
        sendDtlsPackets dt toSendPkts
        for (dcId, label, proto) in toOpen do
            updateDataChannelStats dcId (Some label) (Some "open") 0UL 0UL 0UL 0UL
            safeInvoke this.OnDataChannelOpen (dcId, label, proto)

    let startSctp (role: DtlsRole) (dt: IDtlsTransport) =
        let assoc =
            lock sctpLock (fun () ->
                let a = SctpAssociation(5000us, 5000us)
                a.Tick(Environment.TickCount64) |> ignore
                sctp <- Some a
                a)

        if role = DtlsRole.Client then
            let initPkt = lock sctpLock (fun () -> assoc.CreateInit())
            sendDtlsPackets dt [ initPkt ]

        Async.Start(async {
            let buf = Array.zeroCreate<byte> 65536
            let mutable running = true
            while running && not cts.IsCancellationRequested && not closed do
                try
                    let received = dt.Receive(buf, 0, buf.Length, 40)
                    if received > 0 then
                        let respOpt, tickPkts, becameEstablished =
                            lock sctpLock (fun () ->
                                let wasEst = assoc.State = SctpEstablished
                                let r = assoc.HandlePacket(ReadOnlySpan(buf, 0, received))
                                let nowEst = assoc.State = SctpEstablished
                                let ticks =
                                    if nowEst then assoc.Tick(Environment.TickCount64)
                                    else []
                                r, ticks, (not wasEst && nowEst))
                        match respOpt with
                        | Some resp -> sendDtlsPackets dt [ resp ]
                        | None -> ()
                        if becameEstablished then
                            flushPendingDataChannels assoc dt
                        if not (List.isEmpty tickPkts) then
                            sendDtlsPackets dt tickPkts
                        drainSctpEvents assoc dt
                with
                | :? ObjectDisposedException -> running <- false
                | :? OperationCanceledException -> running <- false
                | ex ->
                    if not closed && not cts.IsCancellationRequested then
                        safeInvoke this.OnError (TransportError $"SCTP receive error: {ex.Message}")
        }, cts.Token)

        let t =
            new Timer(
                TimerCallback(fun _ ->
                    if not closed && not cts.IsCancellationRequested then
                        let pkts =
                            lock sctpLock (fun () ->
                                if assoc.State = SctpEstablished then
                                    assoc.Tick(Environment.TickCount64)
                                else [])
                        if not (List.isEmpty pkts) then
                            try sendDtlsPackets dt pkts with _ -> ()),
                null,
                cfg.SctpTickIntervalMs,
                cfg.SctpTickIntervalMs)
        sctpTimer <- Some t

    let startMediaTimers () =
        if Option.isNone pacerTimer then
            pacerTimer <-
                Some (new Timer(TimerCallback(fun _ -> drainPacer ()), null, cfg.PacerIntervalMs, cfg.PacerIntervalMs))

        if Option.isNone jitterTimer then
            jitterTimer <-
                Some (new Timer(TimerCallback(fun _ -> pollAllJitterBuffers ()), null, cfg.JitterPollIntervalMs, cfg.JitterPollIntervalMs))

        if Option.isNone feedbackTimer then
            feedbackTimer <-
                Some (new Timer(
                    TimerCallback(fun _ ->
                        if not closed && dtlsConnected then
                            let t = nowMs ()
                            let pipes = lock rxLock (fun () -> Seq.toList rxPipelines.Values)
                            let nacks = ResizeArray<RtcpPacket>()
                            for p in pipes do
                                let missing = lock p (fun () -> p.Jitter.GetPendingNacks(t))
                                if not (List.isEmpty missing) then
                                    nacks.Add(Nack (rtcpEngine.CreateNack(localFeedbackSsrc, p.Ssrc, missing)))
                            match rtcpEngine.CreateTwccFeedback() with
                            | Some fb -> nacks.Add(Twcc fb)
                            | None -> ()
                            if nacks.Count > 0 then
                                sendSrtcp (List.ofSeq nacks)),
                    null,
                    cfg.FeedbackIntervalMs,
                    cfg.FeedbackIntervalMs))

        if Option.isNone rtcpTimer then
            rtcpTimer <-
                Some (new Timer(
                    TimerCallback(fun _ ->
                        if not closed && dtlsConnected then
                            let t = nowMs ()
                            let now = DateTimeOffset.UtcNow
                            let txSsrcs =
                                jsep.Transceivers
                                |> List.choose (fun tr ->
                                    if not tr.Stopped && (tr.Direction = SendRecv || tr.Direction = SendOnly) then tr.Ssrc
                                    else None)
                                |> List.distinct
                            let pkts =
                                if not (List.isEmpty txSsrcs) then
                                    [
                                        for s in txSsrcs do
                                            yield SR (rtcpEngine.CreateSenderReport(Ssrc.Create s, now, t, includeReceptionReports = true))
                                    ]
                                else
                                    [ RR (rtcpEngine.CreateReceiverReport(localFeedbackSsrc, t)) ]
                            sendSrtcp pkts
                            match iceAgent.NominatedPair with
                            | Some pair ->
                                rtcpEngine.UpdateCandidatePairStats({
                                    Id = pair.Id
                                    TimestampMs = t
                                    LocalCandidate = IceCandidate.toSdpString pair.Local
                                    RemoteCandidate = IceCandidate.toSdpString pair.Remote
                                    State = match pair.State with Succeeded -> "succeeded" | InProgress -> "in-progress" | Waiting -> "waiting" | Frozen -> "frozen" | CandidatePairState.Failed -> "failed"
                                    Nominated = pair.Nominated
                                    BytesSent = 0UL
                                    BytesReceived = 0UL
                                    PacketsSent = uint64 pair.ChecksSent
                                    PacketsReceived = 0UL
                                    CurrentRoundTripTimeMs = None
                                    AvailableOutgoingBitrateBps = Some mediaPacer.TargetBitrateBps
                                })
                            | None -> ()),
                    null,
                    cfg.RtcpIntervalMs,
                    cfg.RtcpIntervalMs))

    let tryStartDtls () =
        let startArgs =
            lock dtlsLock (fun () ->
                if closed || dtlsStarted || dtlsFailed || iceAgent.State <> IceState.Connected then
                    None
                else
                    match dtlsRole, remoteFingerprint with
                    | Some role, Some fp when BidirectionalHelpers.isHexFingerprintValid fp ->
                        dtlsStarted <- true
                        DtlsSession.setRemoteFingerprints [ BidirectionalHelpers.formatFingerprint fp ] dtlsSession
                        Some (role, dtlsSession)
                    | _ -> None)
        match startArgs with
        | Some (role, session) ->
            updateConnectionState ()
            let sendDtls (pkt: byte array) = iceAgent.SendData pkt
            Async.Start(async {
                let! res = DtlsSession.startHandshake role session sendDtls cts.Token |> Async.AwaitTask
                match res with
                | Ok keys ->
                    let isServer = (role = DtlsRole.Server)
                    srtp <- Some (SrtpContext.create keys isServer)
                    dtlsConnected <- true
                    dtlsTransport <- session.DtlsTransport
                    updateConnectionState ()
                    startMediaTimers ()
                    match session.DtlsTransport with
                    | Some dt -> startSctp role dt
                    | None -> ()
                | Error err ->
                    dtlsFailed <- true
                    updateConnectionState ()
                    safeInvoke this.OnError err
            }, cts.Token)
        | None -> ()

    let handleSrtpPacket (data: byte array) =
        match srtp with
        | Some ctx ->
            let copy = Array.copy data
            match SrtpPacket.decrypt ctx (copy.AsMemory()) with
            | Ok rtpPacket ->
                let t = nowMs ()
                match twccExtId with
                | Some twId ->
                    match BidirectionalHelpers.readOneByteExtensionBytes rtpPacket.Header twId with
                    | Some bytes when bytes.Length = 2 ->
                        let twSeq = (uint16 bytes.[0] <<< 8) ||| uint16 bytes.[1]
                        rtcpEngine.RecordTwccArrival(twSeq, t)
                    | _ -> ()
                | None -> ()

                let pt = int rtpPacket.Header.PayloadType.Value
                if not (rtxPayloadTypes.Contains pt) then
                    let pipe = getOrCreateRxPipeline rtpPacket
                    let clockRate = if pipe.Kind = Audio then 48000 else 90000
                    rtcpEngine.OnInboundRtp(rtpPacket, t, kind = pipe.Kind, clockRate = clockRate)
                    let outputs =
                        lock pipe (fun () ->
                            pipe.Jitter.Push(rtpPacket, t)
                            pipe.Jitter.Poll(t))
                    if not (List.isEmpty outputs) then
                        processJitterOutputs pipe outputs
            | Error _ -> ()
        | None -> ()

    let handleSrtcpPacket (data: byte array) =
        match srtp with
        | Some ctx ->
            let copy = Array.copy data
            match SrtcpPacket.decrypt ctx (copy.AsMemory()) with
            | Ok packets ->
                let t = nowMs ()
                for pkt in packets do
                    rtcpEngine.ProcessInboundRtcp(pkt, t)
                    match pkt with
                    | Nack nack ->
                        if mediaPacer.OnNack(nack) > 0 then
                            drainPacer ()
                    | Pli pli ->
                        let mid = resolveMidForOutboundSsrc pli.MediaSsrc.Value
                        safeInvoke this.OnKeyFrameNeeded (mid, pli.MediaSsrc.Value)
                    | Fir fir ->
                        for item in fir.Items do
                            let mid = resolveMidForOutboundSsrc item.Ssrc.Value
                            safeInvoke this.OnKeyFrameNeeded (mid, item.Ssrc.Value)
                    | Twcc fb ->
                        let est = mediaPacer.OnTwccFeedback(fb)
                        safeInvoke this.OnBandwidthEstimate est
                    | RR rr ->
                        for r in rr.ReceptionReports do
                            mediaPacer.OnReceiverReport(r) |> ignore
                    | SR sr ->
                        for r in sr.ReceptionReports do
                            mediaPacer.OnReceiverReport(r) |> ignore
                    | Remb remb ->
                        safeInvoke this.OnBandwidthEstimate (float remb.Bitrate)
                    | RtcpPacket.Unknown _ -> ()
            | Error _ -> ()
        | None -> ()

    let learnNegotiatedMediaFromSdp (parsed: ParsedSdp) =
        let extmapId (urn: string) =
            parsed.MediaSections
            |> List.collect (fun m -> m.Extmaps)
            |> List.tryPick (fun (id, uri) ->
                if uri.IndexOf(urn, StringComparison.OrdinalIgnoreCase) >= 0 then Some id else None)
        match extmapId "sdes:mid" with Some id -> midExtId <- Some id | None -> ()
        match extmapId "transport-wide-cc-extensions" with Some id -> twccExtId <- Some id | None -> ()
        let rtxPts =
            parsed.MediaSections
            |> List.collect (fun m ->
                m.RtpMaps
                |> Map.toList
                |> List.choose (fun (pt, (name, _)) ->
                    if name.Equals("rtx", StringComparison.OrdinalIgnoreCase) then Some pt else None))
            |> Set.ofList
        if not (Set.isEmpty rtxPts) then
            rtxPayloadTypes <- rtxPts

    let emitNewTracks () =
        for t in jsep.Transceivers do
            if not t.Stopped then
                let receives =
                    match t.CurrentDirection with
                    | Some SendRecv | Some RecvOnly -> true
                    | _ ->
                        // Also check RemoteTrackId on offered recvonly/sendrecv
                        Option.isSome t.RemoteTrackId && (t.Direction = SendRecv || t.Direction = RecvOnly)
                if receives then
                    match t.Mid with
                    | Some mid when notifiedTracks.Add(mid) ->
                        safeInvoke this.OnTrack t
                    | _ -> ()

    let extractRemoteSetup (parsed: ParsedSdp) : string option =
        parsed.MediaSections
        |> List.tryPick (fun m -> m.Setup)
        |> Option.orElse parsed.Setup
        |> Option.map (fun s -> s.Trim().ToLowerInvariant())

    let determineLocalDtlsRoleFromLocalSetup (parsed: ParsedSdp) : DtlsRole option =
        match extractRemoteSetup parsed with
        | Some "active" -> Some DtlsRole.Client
        | Some "passive" -> Some DtlsRole.Server
        | _ -> None

    let determineLocalDtlsRoleFromRemoteAnswerSetup (parsed: ParsedSdp) : DtlsRole option =
        match extractRemoteSetup parsed with
        | Some "active" -> Some DtlsRole.Server
        | Some "passive" -> Some DtlsRole.Client
        | _ -> None

    let resolveTxSsrc (t: Transceiver) : Ssrc =
        match t.Ssrc with
        | Some s -> Ssrc.Create s
        | None ->
            let s = Interlocked.Increment(&fallbackTxSsrc)
            t.Ssrc <- Some s
            Ssrc.Create s

    do
        iceAgent.OnCandidateGathered.Add(fun cand ->
            match BidirectionalHelpers.toSdpCandidate cand with
            | Some sc ->
                if lastLocalCandidatesAdded.Add(sc.Raw) then
                    jsep.AddLocalCandidate sc
            | None -> ()
            let mid = primaryBundleMid ()
            safeInvoke this.OnIceCandidate (IceCandidate.toSdpString cand, mid))

        iceAgent.OnStateChanged.Add(fun st ->
            iceState <- st
            safeInvoke this.OnIceConnectionStateChange st
            updateConnectionState ()
            if st = IceState.Connected then
                tryStartDtls ())

        iceAgent.OnDataReceived.Add(fun (data, _from) ->
            if not closed then
                match PacketClassifier.classify (ReadOnlySpan data) with
                | PacketType.Dtls ->
                    let session = lock dtlsLock (fun () -> dtlsSession)
                    DtlsSession.handleIncomingPacket session data
                | PacketType.Srtp ->
                    handleSrtpPacket data
                | PacketType.Srtcp ->
                    handleSrtcpPacket data
                | _ -> ())

    // ---- Events / Callbacks ----

    /// Fired when a local ICE candidate is gathered: `(candidateSdp, mid)`.
    member val OnIceCandidate : string * string -> unit = ignore with get, set
    /// Fired when aggregate PeerConnectionState changes.
    member val OnConnectionStateChange : PeerConnectionState -> unit = ignore with get, set
    /// Fired when ICE state changes.
    member val OnIceConnectionStateChange : IceState -> unit = ignore with get, set
    /// Fired when ICE gathering state changes.
    member val OnIceGatheringStateChange : IceGatheringState -> unit = ignore with get, set
    /// Fired when JSEP signaling state changes.
    member val OnSignalingStateChange : SignalingState -> unit = ignore with get, set
    /// Fired when local media/datachannel/ICE changes require renegotiation.
    member val OnNegotiationNeeded : unit -> unit = ignore with get, set
    /// Fired when a remote media track is negotiated for a transceiver.
    member val OnTrack : Transceiver -> unit = ignore with get, set
    /// Fired when a complete video frame is reassembled from jitter buffer: `(mid, codec, frameBytes, timestamp, isKeyframe)`.
    member val OnVideoFrame : string * Codec * byte array * uint32 * bool -> unit = ignore with get, set
    /// Fired when an audio frame is emitted from jitter buffer: `(mid, opusBytes, timestamp)`.
    member val OnAudioFrame : string * byte array * uint32 -> unit = ignore with get, set
    /// Fired when an audio packet loss (PLC) event occurs: `(mid, seq, timestamp)`.
    member val OnAudioPacketLost : string * uint16 * uint32 -> unit = ignore with get, set
    /// Fired when a DataChannel opens: `(dcId, label, protocol)`.
    member val OnDataChannelOpen : uint16 * string * string -> unit = ignore with get, set
    /// Fired when a DataChannel message arrives: `(dcId, data, isBinary)`.
    member val OnDataChannelMessage : uint16 * byte array * bool -> unit = ignore with get, set
    /// Fired when a DataChannel is closed (locally or via remote RE-CONFIG): `dcId`.
    member val OnDataChannelClose : uint16 -> unit = ignore with get, set
    /// Fired when TWCC/REMB updates the GCC bandwidth estimate (bps).
    member val OnBandwidthEstimate : float -> unit = ignore with get, set
    /// Fired when an inbound PLI/FIR requests a keyframe: `(mid, ssrc)`.
    member val OnKeyFrameNeeded : string * uint32 -> unit = ignore with get, set
    /// Fired on protocol or transport errors.
    member val OnError : WebRtcError -> unit = ignore with get, set

    // ---- Properties ----

    member _.ConnectionState = connState
    member _.IceConnectionState = iceState
    member _.IceGatheringState = iceGatheringState
    member _.SignalingState = jsep.SignalingState
    member _.LocalDescription = jsep.LocalDescription
    member _.RemoteDescription = jsep.RemoteDescription
    member _.LocalFingerprint = localFingerprint
    member _.LocalCandidates = iceAgent.LocalCandidates
    member _.IceAgent = iceAgent
    member _.JsepSession = jsep

    // ---- Signaling & ICE ----

    /// Create an SDP Offer (optionally restarting ICE).
    member _.CreateOffer(?iceRestart: bool) : Result<SessionDescription, WebRtcError> =
        if closed then Error (InvalidState "Peer is closed")
        else
            let restart = defaultArg iceRestart false
            if restart && not iceRestartPending then
                lastLocalCandidatesAdded.Clear()
                iceAgent.RestartIce()
                iceGatheredOnce <- true
                updateIceGatheringState IceGatheringState.Complete
                syncLocalCandidatesToJsep ()
            else
                ensureIceGathered ()
            let effectiveRestart = restart || iceRestartPending
            match jsep.CreateOffer(effectiveRestart) with
            | Error e -> Error e
            | Ok desc ->
                let iceCreds = { Ufrag = iceAgent.LocalUfrag; Pwd = iceAgent.LocalPwd }
                let patched = BidirectionalHelpers.patchSdpWithIce iceCreds iceAgent.LocalCandidates desc.Sdp
                Ok { desc with Sdp = patched }

    /// Create an SDP Answer for the current remote Offer.
    member _.CreateAnswer() : Result<SessionDescription, WebRtcError> =
        if closed then Error (InvalidState "Peer is closed")
        else
            ensureIceGathered ()
            match jsep.CreateAnswer() with
            | Error e -> Error e
            | Ok desc ->
                let iceCreds = { Ufrag = iceAgent.LocalUfrag; Pwd = iceAgent.LocalPwd }
                let patched = BidirectionalHelpers.patchSdpWithIce iceCreds iceAgent.LocalCandidates desc.Sdp
                Ok { desc with Sdp = patched }

    /// Apply a local SessionDescription (`sdpType`, `sdp`).
    member _.SetLocalDescription(sdpType: SdpType, sdp: string) : Result<unit, WebRtcError> =
        if closed then Error (InvalidState "Peer is closed")
        else
            let desc = { Type = sdpType; Sdp = sdp }
            match jsep.SetLocalDescription(desc) with
            | Error e -> Error e
            | Ok () ->
                updateSignalingState ()
                if sdpType = Offer then
                    iceRestartPending <- false
                elif sdpType = Answer || sdpType = PrAnswer then
                    let parsed = SdpCodec.parse sdp
                    learnNegotiatedMediaFromSdp parsed
                    match determineLocalDtlsRoleFromLocalSetup parsed with
                    | Some r -> lock dtlsLock (fun () -> dtlsRole <- Some r)
                    | None -> ()
                    if sdpType = Answer then
                        emitNewTracks ()
                        tryStartDtls ()
                Ok ()

    /// Apply a local SessionDescription record.
    member this.SetLocalDescription(desc: SessionDescription) : Result<unit, WebRtcError> =
        this.SetLocalDescription(desc.Type, desc.Sdp)

    /// Apply a remote SessionDescription (`sdpType`, `sdp`), validating DTLS fingerprint,
    /// feeding ICE credentials/candidates, and selecting DTLS Client vs Server role.
    member _.SetRemoteDescription(sdpType: SdpType, sdp: string) : Result<unit, WebRtcError> =
        if closed then Error (InvalidState "Peer is closed")
        else
            let parsed =
                if sdpType = Rollback then None
                else Some (SdpCodec.parse sdp)

            // Strict remote DTLS fingerprint check before committing SDP
            let fpCheck =
                match sdpType, parsed with
                | Rollback, _ -> Ok None
                | _, Some p ->
                    match SdpCodec.getFingerprint p with
                    | Some fp when BidirectionalHelpers.isHexFingerprintValid fp -> Ok (Some fp)
                    | Some fp -> Error (SignalingError $"Unsupported or empty remote DTLS fingerprint: {fp.Algorithm}")
                    | None -> Error (SignalingError "Remote SDP missing mandatory DTLS fingerprint")
                | _, None -> Ok None

            match fpCheck with
            | Error e -> Error e
            | Ok remoteFpOpt ->
                let prevRemoteIce = jsep.RemoteIceCredentials
                let desc = { Type = sdpType; Sdp = sdp }
                match jsep.SetRemoteDescription(desc) with
                | Error e -> Error e
                | Ok () ->
                    updateSignalingState ()
                    match parsed with
                    | Some p ->
                        learnNegotiatedMediaFromSdp p
                        match remoteFpOpt with
                        | Some fp ->
                            lock dtlsLock (fun () ->
                                remoteFingerprint <- Some fp
                                DtlsSession.setRemoteFingerprints [ BidirectionalHelpers.formatFingerprint fp ] dtlsSession)
                        | None -> ()

                        // Detect remote ICE restart on Offer (new remote ufrag/pwd)
                        let newRemoteIce = SdpCodec.getIceCredentials p
                        let isRemoteIceRestart =
                            match sdpType, prevRemoteIce, newRemoteIce with
                            | Offer, Some prev, Some curr -> prev.Ufrag <> curr.Ufrag || prev.Pwd <> curr.Pwd
                            | _ -> false

                        if isRemoteIceRestart then
                            lastLocalCandidatesAdded.Clear()
                            iceAgent.RestartIce()
                            iceGatheredOnce <- true
                            updateIceGatheringState IceGatheringState.Complete
                            syncLocalCandidatesToJsep ()
                        else
                            ensureIceGathered ()

                        match newRemoteIce with
                        | Some creds -> iceAgent.SetRemoteCredentials creds.Ufrag creds.Pwd
                        | None -> ()

                        let allCands =
                            p.Candidates @ (p.MediaSections |> List.collect (fun m -> m.Candidates))
                            |> List.distinctBy (fun c -> c.Raw)
                        for c in allCands do
                            iceAgent.AddRemoteCandidateFromSdp c.Raw |> ignore

                        if sdpType = Answer then
                            match determineLocalDtlsRoleFromRemoteAnswerSetup p with
                            | Some r -> lock dtlsLock (fun () -> dtlsRole <- Some r)
                            | None -> ()
                            emitNewTracks ()
                            tryStartDtls ()
                        elif sdpType = Offer then
                            emitNewTracks ()
                    | None -> ()
                    Ok ()

    /// Apply a remote SessionDescription record.
    member this.SetRemoteDescription(desc: SessionDescription) : Result<unit, WebRtcError> =
        this.SetRemoteDescription(desc.Type, desc.Sdp)

    /// Add a trickled remote ICE candidate (safely ignores empty/end-of-candidates/`.local` mDNS).
    member _.AddIceCandidate(candidateSdp: string, ?mid: string) : Result<unit, WebRtcError> =
        let _ = mid
        if closed then Error (InvalidState "Peer is closed")
        elif String.IsNullOrWhiteSpace candidateSdp then Ok ()
        elif candidateSdp.Trim().Equals("a=end-of-candidates", StringComparison.OrdinalIgnoreCase)
             || candidateSdp.Trim().Equals("end-of-candidates", StringComparison.OrdinalIgnoreCase) then Ok ()
        else
            iceAgent.AddRemoteCandidateFromSdp candidateSdp |> ignore
            Ok ()

    /// Trigger an RFC 8445 ICE restart (rotates local credentials, re-gathers, and notifies OnNegotiationNeeded).
    member _.RestartIce() =
        if not closed then
            lastLocalCandidatesAdded.Clear()
            iceRestartPending <- true
            iceAgent.RestartIce()
            iceGatheredOnce <- true
            updateIceGatheringState IceGatheringState.Complete
            syncLocalCandidatesToJsep ()
            safeInvoke this.OnNegotiationNeeded ()

    // ---- Transceivers & Tracks ----

    /// Add a media transceiver and emit `OnNegotiationNeeded` if signaling is `Stable`.
    member _.AddTransceiver
        (
            kind: MediaKind,
            ?direction: TransceiverDirection,
            ?trackId: string,
            ?streamIds: string list,
            ?codecPreferences: CodecCapability list
        ) : Result<Transceiver, WebRtcError> =
        if closed then Error (InvalidState "Peer is closed")
        else
            let res =
                jsep.AddTransceiver(
                    kind,
                    ?direction = direction,
                    ?trackId = trackId,
                    ?streamIds = streamIds,
                    ?codecPreferences = codecPreferences)
            match res with
            | Ok t ->
                if jsep.SignalingState = SignalingState.Stable then
                    safeInvoke this.OnNegotiationNeeded ()
                Ok t
            | Error e -> Error e

    /// Remove the outbound track on the transceiver matching `mid` (updating direction and triggering OnNegotiationNeeded).
    member _.RemoveTrack(mid: string) : Result<unit, WebRtcError> =
        if closed then Error (InvalidState "Peer is closed")
        else
            match jsep.Transceivers |> List.tryFind (fun t -> t.Mid = Some mid) with
            | None -> Error (SignalingError $"No transceiver found with mid '{mid}'")
            | Some t ->
                t.LocalTrackId <- None
                t.LocalStreamIds <- []
                t.Direction <-
                    match t.Direction with
                    | SendRecv -> RecvOnly
                    | SendOnly -> Inactive
                    | other -> other
                if jsep.SignalingState = SignalingState.Stable then
                    safeInvoke this.OnNegotiationNeeded ()
                Ok ()

    /// Stop the transceiver with `mid` (sets `m=... 0` on next negotiation).
    member _.StopTransceiver(mid: string) : Result<unit, WebRtcError> =
        if closed then Error (InvalidState "Peer is closed")
        else
            match jsep.StopTransceiver(mid) with
            | Ok () ->
                if jsep.SignalingState = SignalingState.Stable then
                    safeInvoke this.OnNegotiationNeeded ()
                Ok ()
            | Error e -> Error e

    /// Get all transceivers currently in the session.
    member _.GetTransceivers() : Transceiver list =
        jsep.Transceivers

    // ---- DataChannels ----

    /// Create a DataChannel (supports pre-connection, post-connection, DCEP, pre-negotiated, and PR-SCTP options).
    member _.CreateDataChannel(label: string, ?options: DataChannelOptions) : Result<uint16, WebRtcError> =
        if closed then Error (InvalidState "Peer is closed")
        else
            let opts = defaultArg options DataChannelOptions.Default
            let hadDcSection = jsep.HasDataChannel
            match jsep.EnableDataChannel() with
            | Error e -> Error e
            | Ok () ->
                if not hadDcSection && jsep.SignalingState = SignalingState.Stable then
                    safeInvoke this.OnNegotiationNeeded ()

                let immediateSctp =
                    lock sctpLock (fun () ->
                        match sctp, dtlsTransport with
                        | Some assoc, Some dt when assoc.State = SctpEstablished ->
                            assoc.Tick(Environment.TickCount64) |> ignore
                            let sid, pktOpt = assoc.CreateDataChannelWithOptions(label, opts)
                            locallyCreatedStreams.Add(sid) |> ignore
                            dcToStream.[sid] <- sid
                            streamToDc.[sid] <- sid
                            Some (sid, pktOpt, dt)
                        | _ -> None)

                match immediateSctp with
                | Some (sid, pktOpt, dt) ->
                    match pktOpt with
                    | Some p -> sendDtlsPackets dt [ p ]
                    | None -> ()
                    if opts.Negotiated then
                        updateDataChannelStats sid (Some label) (Some "open") 0UL 0UL 0UL 0UL
                        safeInvoke this.OnDataChannelOpen (sid, label, opts.Protocol)
                    else
                        updateDataChannelStats sid (Some label) (Some "connecting") 0UL 0UL 0UL 0UL
                    Ok sid
                | None ->
                    let dcId =
                        lock sctpLock (fun () ->
                            if opts.Negotiated && opts.Id.IsSome then
                                opts.Id.Value
                            else
                                // Pick parity matching expected DTLS/SCTP role to keep dcId == streamId
                                let preferEven =
                                    match dtlsRole with
                                    | Some DtlsRole.Client -> true
                                    | Some DtlsRole.Server -> false
                                    | None -> jsep.SignalingState = HaveRemoteOffer
                                let isUsed (id: uint16) =
                                    pendingDataChannels |> Seq.exists (fun p -> p.DcId = id)
                                    || dcToStream.ContainsKey(id)
                                if preferEven then
                                    while isUsed nextPendingEvenDcId do
                                        nextPendingEvenDcId <- nextPendingEvenDcId + 2us
                                    let id = nextPendingEvenDcId
                                    nextPendingEvenDcId <- nextPendingEvenDcId + 2us
                                    id
                                else
                                    while isUsed nextPendingOddDcId do
                                        nextPendingOddDcId <- nextPendingOddDcId + 2us
                                    let id = nextPendingOddDcId
                                    nextPendingOddDcId <- nextPendingOddDcId + 2us
                                    id)
                    lock sctpLock (fun () ->
                        pendingDataChannels.Add({ DcId = dcId; Label = label; Options = opts }))
                    updateDataChannelStats dcId (Some label) (Some "connecting") 0UL 0UL 0UL 0UL
                    Ok dcId

    /// Send a text or binary message over DataChannel `dcId`.
    member _.SendDataChannel(dcId: uint16, data: byte[], isBinary: bool) : Result<unit, WebRtcError> =
        if closed then Error (InvalidState "Peer is closed")
        elif isNull data then Error (InvalidPacket "DataChannel payload cannot be null")
        else
            let sendRes =
                lock sctpLock (fun () ->
                    match sctp, dtlsTransport with
                    | Some assoc, Some dt when assoc.State = SctpEstablished ->
                        let sid =
                            match dcToStream.TryGetValue(dcId) with
                            | true, s -> s
                            | false, _ -> dcId
                        assoc.Tick(Environment.TickCount64) |> ignore
                        let firstPkt =
                            if isBinary then assoc.SendBinary sid data
                            else assoc.SendString sid (Encoding.UTF8.GetString data)
                        let burstPkts = assoc.Tick(Environment.TickCount64)
                        Ok (dt, firstPkt :: burstPkts)
                    | _ ->
                        Error (InvalidState "SCTP DataChannel transport is not connected"))
            match sendRes with
            | Ok (dt, pkts) ->
                sendDtlsPackets dt pkts
                updateDataChannelStats dcId None None 1UL (uint64 data.Length) 0UL 0UL
                Ok ()
            | Error e -> Error e

    /// Close DataChannel `dcId` using RFC 6525 SCTP RE-CONFIG stream reset.
    member _.CloseDataChannel(dcId: uint16) : Result<unit, WebRtcError> =
        if closed then Error (InvalidState "Peer is closed")
        else
            let closeRes =
                lock sctpLock (fun () ->
                    match sctp, dtlsTransport with
                    | Some assoc, Some dt when assoc.State = SctpEstablished ->
                        let sid =
                            match dcToStream.TryGetValue(dcId) with
                            | true, s -> s
                            | false, _ -> dcId
                        Ok (dt, assoc.CloseDataChannel sid)
                    | _ ->
                        let removed = pendingDataChannels.RemoveAll(Predicate(fun p -> p.DcId = dcId)) > 0
                        if removed then Ok (Unchecked.defaultof<IDtlsTransport>, None)
                        else Error (InvalidState "SCTP association is not connected"))
            match closeRes with
            | Ok (dt, Some pkt) ->
                sendDtlsPackets dt [ pkt ]
                updateDataChannelStats dcId None (Some "closing") 0UL 0UL 0UL 0UL
                Ok ()
            | Ok (_, None) ->
                updateDataChannelStats dcId None (Some "closed") 0UL 0UL 0UL 0UL
                Ok ()
            | Error e -> Error e

    /// Get the current queued/unacked byte count (`BufferedAmount`) for DataChannel `dcId`.
    member _.GetDataChannelBufferedAmount(dcId: uint16) : uint64 =
        lock sctpLock (fun () ->
            match sctp with
            | Some assoc ->
                let sid =
                    match dcToStream.TryGetValue(dcId) with
                    | true, s -> s
                    | false, _ -> dcId
                assoc.BufferedAmount(sid)
            | None -> 0UL)

    // ---- Media Sending ----

    /// Packetize, pace, TWCC/MID-tag, SRTP-encrypt and transmit a video frame on transceiver `mid`.
    member _.SendVideoFrame
        (
            mid: string,
            codec: Codec,
            frameBytes: byte[],
            timestamp: uint32,
            isKeyframe: bool
        ) : Result<unit, WebRtcError> =
        if closed then Error (InvalidState "Peer is closed")
        elif isNull frameBytes || frameBytes.Length = 0 then Error (InvalidPacket "Video frame cannot be empty")
        elif Option.isNone srtp then Error (InvalidState "DTLS-SRTP is not connected")
        else
            match jsep.Transceivers |> List.tryFind (fun t -> t.Mid = Some mid && not t.Stopped) with
            | None -> Error (SignalingError $"No active transceiver found for mid '{mid}'")
            | Some t when t.Kind <> Video -> Error (SignalingError $"Transceiver '{mid}' is not a Video transceiver")
            | Some t ->
                let ssrc = resolveTxSsrc t
                let pt =
                    t.NegotiatedCodecs
                    |> List.tryFind (BidirectionalHelpers.codecMatches codec)
                    |> Option.map (fun c -> byte c.PayloadType)
                    |> Option.defaultWith (fun () -> byte (Codec.toPayloadType codec))
                let payloads =
                    match codec with
                    | Codec.H264 ->
                        H264Packetizer.packetizePayloads H264Packetizer.DefaultMtu frameBytes
                    | Codec.VP8 ->
                        let picId =
                            lock txSeqLock (fun () ->
                                let cur = match vp8PicIds.TryGetValue(mid) with true, v -> v | false, _ -> 0us
                                vp8PicIds.[mid] <- (cur + 1us) &&& 0x7FFFus
                                cur)
                        Vp8Packetizer.packetizePayloads Vp8Packetizer.DefaultMtu (Some picId) frameBytes
                    | _ ->
                        [ (frameBytes, true) ]
                if List.isEmpty payloads then
                    Error (InvalidPacket "Packetizer produced zero RTP payloads for video frame")
                else
                    let midExt = midExtId |> Option.map (fun id -> id, mid)
                    let payloadType = PayloadType.Create pt
                    for (payload, marker) in payloads do
                        let pkt = BidirectionalHelpers.createRtpWithExtensions payloadType ssrc 0us timestamp marker midExt twccExtId payload
                        let stamped = mediaPacer.StampExisting(ssrc, pkt, timestamp = timestamp)
                        mediaPacer.Enqueue(stamped, false)
                    rtcpEngine.OnOutboundFrameEncoded(ssrc, isKeyframe)
                    drainPacer ()
                    Ok ()

    /// Packetize, pace, TWCC/MID-tag, SRTP-encrypt and transmit an Opus audio frame on transceiver `mid`.
    member _.SendAudioFrame(mid: string, opusBytes: byte[], timestamp: uint32) : Result<unit, WebRtcError> =
        if closed then Error (InvalidState "Peer is closed")
        elif isNull opusBytes || opusBytes.Length = 0 then Error (InvalidPacket "Audio frame cannot be empty")
        elif Option.isNone srtp then Error (InvalidState "DTLS-SRTP is not connected")
        else
            match jsep.Transceivers |> List.tryFind (fun t -> t.Mid = Some mid && not t.Stopped) with
            | None -> Error (SignalingError $"No active transceiver found for mid '{mid}'")
            | Some t when t.Kind <> Audio -> Error (SignalingError $"Transceiver '{mid}' is not an Audio transceiver")
            | Some t ->
                let ssrc = resolveTxSsrc t
                let pt =
                    t.NegotiatedCodecs
                    |> List.tryFind (BidirectionalHelpers.codecMatches Codec.Opus)
                    |> Option.map (fun c -> byte c.PayloadType)
                    |> Option.defaultValue (byte (Codec.toPayloadType Codec.Opus))
                let midExt = midExtId |> Option.map (fun id -> id, mid)
                let pkt =
                    BidirectionalHelpers.createRtpWithExtensions
                        (PayloadType.Create pt) ssrc 0us timestamp false midExt twccExtId opusBytes
                let stamped = mediaPacer.StampExisting(ssrc, pkt, timestamp = timestamp)
                mediaPacer.Enqueue(stamped, false)
                rtcpEngine.OnOutboundFrameEncoded(ssrc, false)
                drainPacer ()
                Ok ()

    // ---- Stats & Lifecycle ----

    /// Return a W3C `RTCStatsReport`-compatible stats snapshot.
    member _.GetStats() : RtcStatsSnapshot =
        rtcpEngine.GetStats(nowMs ())

    /// Gracefully close SCTP, DTLS, ICE, JSEP, and stop background timers.
    member _.Close() =
        let shouldClose =
            lock stateLock (fun () ->
                if closed then false
                else
                    closed <- true
                    true)
        if shouldClose then
            cts.Cancel()
            let disposeTimer (tOpt: Timer option) =
                match tOpt with Some t -> (try t.Dispose() with _ -> ()) | None -> ()
            disposeTimer pacerTimer; pacerTimer <- None
            disposeTimer jitterTimer; jitterTimer <- None
            disposeTimer feedbackTimer; feedbackTimer <- None
            disposeTimer rtcpTimer; rtcpTimer <- None
            disposeTimer sctpTimer; sctpTimer <- None

            jsep.Close()
            updateSignalingState ()
            lock dtlsLock (fun () ->
                try DtlsSession.close dtlsSession with _ -> ())
            iceAgent.Close()
            updateConnectionState ()

    interface IDisposable with
        member this.Dispose() =
            if not disposed then
                disposed <- true
                this.Close()
                (iceAgent :> IDisposable).Dispose()
                cts.Dispose()
