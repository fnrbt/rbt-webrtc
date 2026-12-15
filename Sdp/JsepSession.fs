namespace Rbt.WebRtc.Sdp

open System
open Rbt.WebRtc

type SignalingState =
    | Stable
    | HaveLocalOffer
    | HaveRemoteOffer
    | HaveLocalPrAnswer
    | HaveRemotePrAnswer
    | Closed

type SdpType =
    | Offer
    | PrAnswer
    | Answer
    | Rollback

type SessionDescription = {
    Type: SdpType
    Sdp: string
}

type TransceiverDirection =
    | SendRecv
    | SendOnly
    | RecvOnly
    | Inactive

module TransceiverDirection =
    let toSdpString = function
        | SendRecv -> "sendrecv"
        | SendOnly -> "sendonly"
        | RecvOnly -> "recvonly"
        | Inactive -> "inactive"

    let ofSdpString (s: string) =
        match s.Trim().ToLowerInvariant() with
        | "sendrecv" -> Some SendRecv
        | "sendonly" -> Some SendOnly
        | "recvonly" -> Some RecvOnly
        | "inactive" -> Some Inactive
        | _ -> None

    /// RFC 3264 / RFC 8829 answer direction given remote offer direction and local desired direction.
    let negotiateAnswer (offered: TransceiverDirection) (desired: TransceiverDirection) =
        match offered, desired with
        | SendRecv, d -> d
        | SendOnly, (SendRecv | RecvOnly) -> RecvOnly
        | SendOnly, (SendOnly | Inactive) -> Inactive
        | RecvOnly, (SendRecv | SendOnly) -> SendOnly
        | RecvOnly, (RecvOnly | Inactive) -> Inactive
        | Inactive, _ -> Inactive

    /// Convert an answerer's direction into the offerer's effective currentDirection.
    let flipForOfferer = function
        | SendRecv -> SendRecv
        | SendOnly -> RecvOnly
        | RecvOnly -> SendOnly
        | Inactive -> Inactive

type CodecCapability = {
    PayloadType: int
    Name: string
    ClockRate: int
    Channels: int option
    Fmtp: string option
    RtcpFb: string list
    AssociatedPt: int option
}

module DefaultCodecs =
    let opus = {
        PayloadType = 111
        Name = "opus"
        ClockRate = 48000
        Channels = Some 2
        Fmtp = Some "minptime=10;useinbandfec=1"
        RtcpFb = [ "nack"; "transport-cc" ]
        AssociatedPt = None
    }

    let vp8 = {
        PayloadType = 96
        Name = "VP8"
        ClockRate = 90000
        Channels = None
        Fmtp = None
        RtcpFb = [ "nack"; "nack pli"; "goog-remb"; "transport-cc" ]
        AssociatedPt = None
    }

    let vp8Rtx = {
        PayloadType = 97
        Name = "rtx"
        ClockRate = 90000
        Channels = None
        Fmtp = Some "apt=96"
        RtcpFb = []
        AssociatedPt = Some 96
    }

    let vp9 = {
        PayloadType = 98
        Name = "VP9"
        ClockRate = 90000
        Channels = None
        Fmtp = Some "profile-id=0"
        RtcpFb = [ "nack"; "nack pli"; "goog-remb"; "transport-cc" ]
        AssociatedPt = None
    }

    let vp9Rtx = {
        PayloadType = 99
        Name = "rtx"
        ClockRate = 90000
        Channels = None
        Fmtp = Some "apt=98"
        RtcpFb = []
        AssociatedPt = Some 98
    }

    let h264ConstrainedBaseline = {
        PayloadType = 100
        Name = "H264"
        ClockRate = 90000
        Channels = None
        Fmtp = Some "level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e01f"
        RtcpFb = [ "nack"; "nack pli"; "goog-remb"; "transport-cc" ]
        AssociatedPt = None
    }

    let h264ConstrainedBaselineRtx = {
        PayloadType = 101
        Name = "rtx"
        ClockRate = 90000
        Channels = None
        Fmtp = Some "apt=100"
        RtcpFb = []
        AssociatedPt = Some 100
    }

    let h264Baseline = {
        PayloadType = 102
        Name = "H264"
        ClockRate = 90000
        Channels = None
        Fmtp = Some "level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42001f"
        RtcpFb = [ "nack"; "nack pli"; "goog-remb"; "transport-cc" ]
        AssociatedPt = None
    }

    let h264BaselineRtx = {
        PayloadType = 103
        Name = "rtx"
        ClockRate = 90000
        Channels = None
        Fmtp = Some "apt=102"
        RtcpFb = []
        AssociatedPt = Some 102
    }

    let audio = [ opus ]
    let video = [
        vp8; vp8Rtx
        h264ConstrainedBaseline; h264ConstrainedBaselineRtx
        h264Baseline; h264BaselineRtx
        vp9; vp9Rtx
    ]

    let extmaps = [
        (1, "urn:ietf:params:rtp-hdrext:sdes:mid")
        (2, "urn:ietf:params:rtp-hdrext:sdes:rtp-stream-id")
        (3, "http://www.ietf.org/id/draft-holmer-rmcat-transport-wide-cc-extensions-01")
    ]

type Transceiver = {
    mutable Mid: string option
    Kind: MediaKind
    mutable Direction: TransceiverDirection
    mutable CurrentDirection: TransceiverDirection option
    mutable LocalTrackId: string option
    mutable LocalStreamIds: string list
    mutable RemoteTrackId: string option
    mutable RemoteStreamIds: string list
    mutable CodecPreferences: CodecCapability list
    mutable NegotiatedCodecs: CodecCapability list
    mutable Ssrc: uint32 option
    mutable RtxSsrc: uint32 option
    mutable Stopped: bool
    mutable Port: int
}

type OfferOptions = {
    IceRestart: bool
}

type JsepConfig = {
    IceCredentials: IceCredentials option
    Fingerprint: DtlsFingerprint
    ConnectionIp: string
    ConnectionPort: int
    IceLite: bool
    SctpPort: int
    MaxMessageSize: int
    LocalCandidates: SdpCandidate list
    EndOfCandidates: bool
    SupportedAudioCodecs: CodecCapability list
    SupportedVideoCodecs: CodecCapability list
    SupportedExtmaps: (int * string) list
}

module JsepConfig =
    let generateIceCredentials () : IceCredentials =
        let chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
        let ufrag = String([| for _ in 1..8 -> chars.[Random.Shared.Next(chars.Length)] |])
        let pwd = String([| for _ in 1..24 -> chars.[Random.Shared.Next(chars.Length)] |])
        { Ufrag = ufrag; Pwd = pwd }

    let createDefault (fingerprint: DtlsFingerprint) : JsepConfig = {
        IceCredentials = None
        Fingerprint = fingerprint
        ConnectionIp = "0.0.0.0"
        ConnectionPort = 9
        IceLite = false
        SctpPort = 5000
        MaxMessageSize = 262144
        LocalCandidates = []
        EndOfCandidates = false
        SupportedAudioCodecs = DefaultCodecs.audio
        SupportedVideoCodecs = DefaultCodecs.video
        SupportedExtmaps = DefaultCodecs.extmaps
    }

module private JsepCodecHelper =
    let parseFmtpParams (fmtp: string option) : Map<string, string> =
        match fmtp with
        | None -> Map.empty
        | Some s ->
            s.Split(';', StringSplitOptions.RemoveEmptyEntries)
            |> Array.choose (fun kv ->
                let idx = kv.IndexOf('=')
                if idx > 0 then
                    Some (kv.[..idx-1].Trim().ToLowerInvariant(), kv.[idx+1..].Trim())
                else None)
            |> Map.ofArray

    let parseApt (fmtp: string option) : int option =
        let p = parseFmtpParams fmtp
        match Map.tryFind "apt" p with
        | Some v ->
            match Int32.TryParse(v) with
            | true, pt -> Some pt
            | _ -> None
        | None -> None

    let extractMediaCodecs (m: SdpMediaSection) : CodecCapability list =
        m.PayloadTypes
        |> List.choose (fun pt ->
            match Map.tryFind pt m.RtpMaps with
            | Some (name, rate) ->
                let fmtp = Map.tryFind pt m.Fmtps
                let rtcpFb =
                    let specific = Map.tryFind pt m.RtcpFb |> Option.defaultValue []
                    specific @ m.WildcardRtcpFb |> List.distinct
                let apt =
                    if name.Equals("rtx", StringComparison.OrdinalIgnoreCase) then parseApt fmtp
                    else None
                Some {
                    PayloadType = pt
                    Name = name
                    ClockRate = rate
                    Channels = Map.tryFind pt m.RtpMapChannels
                    Fmtp = fmtp
                    RtcpFb = rtcpFb
                    AssociatedPt = apt
                }
            | None -> None)

    let private h264ProfilesMatch (p1: string option) (p2: string option) =
        match p1, p2 with
        | Some a, Some b when a.Length >= 4 && b.Length >= 4 ->
            let aProfile = a.Substring(0, 2).ToLowerInvariant()
            let bProfile = b.Substring(0, 2).ToLowerInvariant()
            let aIop = a.Substring(2, 2).ToLowerInvariant()
            let bIop = b.Substring(2, 2).ToLowerInvariant()
            aProfile = bProfile && aIop = bIop
        | None, None -> true
        | _ -> false

    let codecsMatch (remote: CodecCapability) (local: CodecCapability) : bool =
        if not (remote.Name.Equals(local.Name, StringComparison.OrdinalIgnoreCase)) then false
        elif remote.ClockRate <> local.ClockRate then false
        elif remote.Name.Equals("rtx", StringComparison.OrdinalIgnoreCase) then false
        elif remote.Name.Equals("opus", StringComparison.OrdinalIgnoreCase) then
            match remote.Channels, local.Channels with
            | Some rc, Some lc -> rc = lc
            | _ -> true
        elif remote.Name.Equals("H264", StringComparison.OrdinalIgnoreCase) then
            let rp = parseFmtpParams remote.Fmtp
            let lp = parseFmtpParams local.Fmtp
            let rPkt = Map.tryFind "packetization-mode" rp |> Option.defaultValue "0"
            let lPkt = Map.tryFind "packetization-mode" lp |> Option.defaultValue "0"
            rPkt = lPkt && h264ProfilesMatch (Map.tryFind "profile-level-id" rp) (Map.tryFind "profile-level-id" lp)
        elif remote.Name.Equals("VP9", StringComparison.OrdinalIgnoreCase) then
            let rp = parseFmtpParams remote.Fmtp
            let lp = parseFmtpParams local.Fmtp
            let rProf = Map.tryFind "profile-id" rp |> Option.defaultValue "0"
            let lProf = Map.tryFind "profile-id" lp |> Option.defaultValue "0"
            rProf = lProf
        else
            true

    let intersectFeedback (remoteFb: string list) (localFb: string list) : string list =
        let localSet = localFb |> List.map (fun s -> s.Trim().ToLowerInvariant()) |> Set.ofList
        remoteFb
        |> List.filter (fun fb -> localSet.Contains(fb.Trim().ToLowerInvariant()))
        |> List.distinct

    let intersectCodecs (remoteCodecs: CodecCapability list) (localPrefs: CodecCapability list) : CodecCapability list =
        let localRtxEnabled =
            localPrefs |> List.exists (fun c -> c.Name.Equals("rtx", StringComparison.OrdinalIgnoreCase))
        let remoteRtxByApt =
            remoteCodecs
            |> List.choose (fun c ->
                if c.Name.Equals("rtx", StringComparison.OrdinalIgnoreCase) then
                    c.AssociatedPt |> Option.map (fun apt -> apt, c)
                else None)
            |> Map.ofList

        let mutable matched = []
        for rc in remoteCodecs do
            if not (rc.Name.Equals("rtx", StringComparison.OrdinalIgnoreCase)) then
                match localPrefs |> List.tryFind (codecsMatch rc) with
                | Some lc ->
                    let fb = intersectFeedback rc.RtcpFb lc.RtcpFb
                    let negotiated = { rc with RtcpFb = fb }
                    matched <- matched @ [negotiated]
                    if localRtxEnabled then
                        match Map.tryFind rc.PayloadType remoteRtxByApt with
                        | Some rtx -> matched <- matched @ [rtx]
                        | None -> ()
                | None -> ()
        matched

    let intersectExtmaps (remoteExts: (int * string) list) (localExts: (int * string) list) : (int * string) list =
        let localUris = localExts |> List.map (fun (_, u) -> u.Trim().ToLowerInvariant()) |> Set.ofList
        remoteExts
        |> List.filter (fun (_, u) -> localUris.Contains(u.Trim().ToLowerInvariant()))

    let negotiateAnswerSetup (remoteSetup: string option) : string =
        match remoteSetup |> Option.map (fun s -> s.Trim().ToLowerInvariant()) with
        | Some "active" -> "passive"
        | Some "passive" -> "active"
        | Some "actpass" | None | Some _ -> "active"

type private DataChannelSlot = {
    mutable Mid: string option
    mutable SctpPort: int
    mutable MaxMessageSize: int
    mutable Stopped: bool
    mutable Port: int
}

type private MediaSlot =
    | TransceiverSlot of Transceiver
    | DataChannelSlot of DataChannelSlot

type private SessionSnapshot = {
    Slots: MediaSlot list
    LocalIce: IceCredentials
    RemoteIce: IceCredentials option
    RemoteFingerprint: DtlsFingerprint option
    CurrentLocal: SessionDescription option
    CurrentRemote: SessionDescription option
    NextMidIndex: int
    NextSsrc: uint32
    RemoteIceRestarted: bool
}

type JsepSession(config: JsepConfig) =
    let mutable signalingState = SignalingState.Stable
    let mutable localIce =
        config.IceCredentials
        |> Option.defaultWith JsepConfig.generateIceCredentials
    let mutable remoteIce : IceCredentials option = None
    let mutable remoteFingerprint : DtlsFingerprint option = None
    let mutable currentLocal : SessionDescription option = None
    let mutable pendingLocal : SessionDescription option = None
    let mutable currentRemote : SessionDescription option = None
    let mutable pendingRemote : SessionDescription option = None
    let mutable localCandidates : SdpCandidate list = config.LocalCandidates
    let mutable endOfCandidates : bool = config.EndOfCandidates
    let mutable slots : MediaSlot list = []
    let mutable nextMidIndex = 0
    let mutable nextSsrc = 100001u
    let mutable sdpVersion = 2L
    let mutable remoteIceRestarted = false
    let mutable lastRemoteOfferSections : SdpMediaSection list = []
    let mutable rollbackSnapshot : SessionSnapshot option = None

    let cloneTransceiver (t: Transceiver) : Transceiver = {
        Mid = t.Mid
        Kind = t.Kind
        Direction = t.Direction
        CurrentDirection = t.CurrentDirection
        LocalTrackId = t.LocalTrackId
        LocalStreamIds = t.LocalStreamIds
        RemoteTrackId = t.RemoteTrackId
        RemoteStreamIds = t.RemoteStreamIds
        CodecPreferences = t.CodecPreferences
        NegotiatedCodecs = t.NegotiatedCodecs
        Ssrc = t.Ssrc
        RtxSsrc = t.RtxSsrc
        Stopped = t.Stopped
        Port = t.Port
    }

    let cloneSlot = function
        | TransceiverSlot t -> TransceiverSlot (cloneTransceiver t)
        | DataChannelSlot dc ->
            DataChannelSlot {
                Mid = dc.Mid
                SctpPort = dc.SctpPort
                MaxMessageSize = dc.MaxMessageSize
                Stopped = dc.Stopped
                Port = dc.Port
            }

    let saveSnapshot () =
        rollbackSnapshot <- Some {
            Slots = slots |> List.map cloneSlot
            LocalIce = localIce
            RemoteIce = remoteIce
            RemoteFingerprint = remoteFingerprint
            CurrentLocal = currentLocal
            CurrentRemote = currentRemote
            NextMidIndex = nextMidIndex
            NextSsrc = nextSsrc
            RemoteIceRestarted = remoteIceRestarted
        }

    let restoreSnapshot () =
        match rollbackSnapshot with
        | Some snap ->
            slots <- snap.Slots |> List.map cloneSlot
            localIce <- snap.LocalIce
            remoteIce <- snap.RemoteIce
            remoteFingerprint <- snap.RemoteFingerprint
            currentLocal <- snap.CurrentLocal
            currentRemote <- snap.CurrentRemote
            nextMidIndex <- snap.NextMidIndex
            nextSsrc <- snap.NextSsrc
            remoteIceRestarted <- snap.RemoteIceRestarted
            rollbackSnapshot <- None
        | None -> ()

    let allocMid (usedMids: Set<string>) =
        let mutable candidate = string nextMidIndex
        while usedMids.Contains candidate do
            nextMidIndex <- nextMidIndex + 1
            candidate <- string nextMidIndex
        nextMidIndex <- nextMidIndex + 1
        candidate

    let allocSsrc () =
        let s = nextSsrc
        nextSsrc <- nextSsrc + 1u
        s

    let usedMidSet () =
        slots
        |> List.choose (function
            | TransceiverSlot t -> t.Mid
            | DataChannelSlot dc -> dc.Mid)
        |> Set.ofList

    let defaultCodecsFor (kind: MediaKind) (prefs: CodecCapability list) =
        if not (List.isEmpty prefs) then prefs
        else
            match kind with
            | Audio -> config.SupportedAudioCodecs
            | Video -> config.SupportedVideoCodecs
            | Application -> []

    let buildMediaSection
        (ice: IceCredentials)
        (kind: MediaKind)
        (port: int)
        (mid: string)
        (setup: string)
        (direction: TransceiverDirection option)
        (codecs: CodecCapability list)
        (extmaps: (int * string) list)
        (msids: (string * string option) list)
        (ssrc: uint32 option)
        (rtxSsrc: uint32 option)
        (sctpPort: int option)
        (maxMsgSize: int option)
        (stopped: bool)
        : SdpMediaSection =

        let effectivePort = if stopped then 0 else port
        if kind = Application then
            {
                Kind = Application
                Port = effectivePort
                Protocol = "UDP/DTLS/SCTP"
                PayloadTypes = []
                MediaFormats = [ "webrtc-datachannel" ]
                ConnectionAddress = Some config.ConnectionIp
                IceUfrag = Some ice.Ufrag
                IcePwd = Some ice.Pwd
                IceLite = config.IceLite
                IceOptions = [ "trickle" ]
                Fingerprint = Some config.Fingerprint
                Setup = Some setup
                Mid = Some mid
                Msids = []
                Candidates = if stopped then [] else localCandidates
                EndOfCandidates = (not stopped) && endOfCandidates
                SctpPort = if stopped then None else sctpPort
                MaxMessageSize = if stopped then None else maxMsgSize
                BundleOnly = false
                RtcpMux = false
                RtcpRsize = false
                Ssrcs = []
                SsrcGroups = []
                RtpMaps = Map.empty
                RtpMapChannels = Map.empty
                Fmtps = Map.empty
                RtcpFb = Map.empty
                WildcardRtcpFb = []
                Extmaps = []
                Direction = None
                Rids = []
                SimulcastDir = None
                SimulcastRids = []
            }
        else
            let pts = codecs |> List.map (fun c -> c.PayloadType)
            let rtpMaps =
                codecs
                |> List.map (fun c -> c.PayloadType, (c.Name, c.ClockRate))
                |> Map.ofList
            let rtpMapChannels =
                codecs
                |> List.choose (fun c -> c.Channels |> Option.map (fun ch -> c.PayloadType, ch))
                |> Map.ofList
            let fmtps =
                codecs
                |> List.choose (fun c -> c.Fmtp |> Option.map (fun f -> c.PayloadType, f))
                |> Map.ofList
            let rtcpFb =
                codecs
                |> List.filter (fun c -> not (List.isEmpty c.RtcpFb))
                |> List.map (fun c -> c.PayloadType, c.RtcpFb)
                |> Map.ofList
            let dir = if stopped then Inactive else (direction |> Option.defaultValue SendRecv)
            let sendsMedia = (not stopped) && (dir = SendRecv || dir = SendOnly)
            let cname = $"rbt-{mid}"
            let ssrcs, ssrcGroups =
                if sendsMedia then
                    match ssrc, rtxSsrc with
                    | Some s, Some rtx ->
                        [ (s, Some cname); (rtx, Some cname) ], [ ("FID", [ s; rtx ]) ]
                    | Some s, None ->
                        [ (s, Some cname) ], []
                    | _ -> [], []
                else [], []
            let activeMsids = if sendsMedia then msids else []

            {
                Kind = kind
                Port = effectivePort
                Protocol = "UDP/TLS/RTP/SAVPF"
                PayloadTypes = pts
                MediaFormats = pts |> List.map string
                ConnectionAddress = Some config.ConnectionIp
                IceUfrag = Some ice.Ufrag
                IcePwd = Some ice.Pwd
                IceLite = config.IceLite
                IceOptions = [ "trickle" ]
                Fingerprint = Some config.Fingerprint
                Setup = Some setup
                Mid = Some mid
                Msids = activeMsids
                Candidates = if stopped then [] else localCandidates
                EndOfCandidates = (not stopped) && endOfCandidates
                SctpPort = None
                MaxMessageSize = None
                BundleOnly = false
                RtcpMux = not stopped
                RtcpRsize = not stopped
                Ssrcs = ssrcs
                SsrcGroups = ssrcGroups
                RtpMaps = rtpMaps
                RtpMapChannels = rtpMapChannels
                Fmtps = fmtps
                RtcpFb = rtcpFb
                WildcardRtcpFb = []
                Extmaps = if stopped then [] else extmaps
                Direction = Some (TransceiverDirection.toSdpString dir)
                Rids = []
                SimulcastDir = None
                SimulcastRids = []
            }

    let buildParsedSdp (ice: IceCredentials) (sections: SdpMediaSection list) : ParsedSdp =
        sdpVersion <- sdpVersion + 1L
        let bundleMids =
            sections
            |> List.filter (fun s -> s.Port > 0)
            |> List.choose (fun s -> s.Mid)
        let groups =
            if List.isEmpty bundleMids then []
            else [ ("BUNDLE", bundleMids) ]
        let streamIds =
            sections
            |> List.collect (fun s -> s.Msids |> List.map fst)
            |> List.distinct
        {
            Version = 0
            Origin = $"- {DateTimeOffset.UtcNow.ToUnixTimeSeconds()} {sdpVersion} IN IP4 127.0.0.1"
            SessionName = "-"
            Timing = "0 0"
            ConnectionAddress = Some config.ConnectionIp
            IceUfrag = Some ice.Ufrag
            IcePwd = Some ice.Pwd
            IceLite = config.IceLite
            IceOptions = [ "trickle" ]
            Fingerprint = Some config.Fingerprint
            Setup = None
            Direction = None
            EndOfCandidates = false
            Candidates = []
            Extmaps = []
            MsidSemantics = [ ("WMS", if List.isEmpty streamIds then [ "*" ] else streamIds) ]
            Groups = groups
            MediaSections = sections
        }

    let findSlotByMid (mid: string) =
        slots
        |> List.tryFind (function
            | TransceiverSlot t -> t.Mid = Some mid
            | DataChannelSlot dc -> dc.Mid = Some mid)

    member _.SignalingState = signalingState
    member _.CurrentLocalDescription = currentLocal
    member _.PendingLocalDescription = pendingLocal
    member _.CurrentRemoteDescription = currentRemote
    member _.PendingRemoteDescription = pendingRemote
    member _.LocalDescription = pendingLocal |> Option.orElse currentLocal
    member _.RemoteDescription = pendingRemote |> Option.orElse currentRemote
    member _.LocalIceCredentials = localIce
    member _.RemoteIceCredentials = remoteIce
    member _.RemoteFingerprint = remoteFingerprint
    member _.Transceivers =
        slots
        |> List.choose (function TransceiverSlot t -> Some t | DataChannelSlot _ -> None)
    member _.HasDataChannel =
        slots
        |> List.exists (function DataChannelSlot dc when not dc.Stopped -> true | _ -> false)
    member _.DataChannelMid =
        slots
        |> List.tryPick (function DataChannelSlot dc when not dc.Stopped -> dc.Mid | _ -> None)

    member _.AddLocalCandidate(candidate: SdpCandidate) =
        localCandidates <- localCandidates @ [ candidate ]

    member _.SetEndOfCandidates(done_: bool) =
        endOfCandidates <- done_

    member _.AddTransceiver
        (kind: MediaKind,
         ?direction: TransceiverDirection,
         ?trackId: string,
         ?streamIds: string list,
         ?codecPreferences: CodecCapability list) : Result<Transceiver, WebRtcError> =
        if signalingState = Closed then
            Error (InvalidState "Cannot add transceiver when JsepSession is Closed")
        elif kind = Application then
            Error (SignalingError "Use EnableDataChannel() for application/SCTP sections")
        else
            let t = {
                Mid = None
                Kind = kind
                Direction = defaultArg direction SendRecv
                CurrentDirection = None
                LocalTrackId = trackId
                LocalStreamIds = defaultArg streamIds []
                RemoteTrackId = None
                RemoteStreamIds = []
                CodecPreferences = defaultArg codecPreferences []
                NegotiatedCodecs = []
                Ssrc = None
                RtxSsrc = None
                Stopped = false
                Port = config.ConnectionPort
            }
            slots <- slots @ [ TransceiverSlot t ]
            Ok t

    member _.StopTransceiver(mid: string) : Result<unit, WebRtcError> =
        if signalingState = Closed then
            Error (InvalidState "Cannot stop transceiver when JsepSession is Closed")
        else
            match findSlotByMid mid with
            | Some (TransceiverSlot t) ->
                t.Stopped <- true
                t.Direction <- Inactive
                t.Port <- 0
                Ok ()
            | Some (DataChannelSlot dc) ->
                dc.Stopped <- true
                dc.Port <- 0
                Ok ()
            | None ->
                Error (SignalingError $"No transceiver found with mid '{mid}'")

    member _.EnableDataChannel(?sctpPort: int, ?maxMessageSize: int) : Result<unit, WebRtcError> =
        if signalingState = Closed then
            Error (InvalidState "Cannot enable DataChannel when JsepSession is Closed")
        else
            let exists =
                slots |> List.exists (function DataChannelSlot dc when not dc.Stopped -> true | _ -> false)
            if not exists then
                let dc = {
                    Mid = None
                    SctpPort = defaultArg sctpPort config.SctpPort
                    MaxMessageSize = defaultArg maxMessageSize config.MaxMessageSize
                    Stopped = false
                    Port = config.ConnectionPort
                }
                slots <- slots @ [ DataChannelSlot dc ]
            Ok ()

    member this.CreateOffer(?iceRestart: bool) : Result<SessionDescription, WebRtcError> =
        let restart = defaultArg iceRestart false
        this.CreateOffer({ IceRestart = restart })

    member _.CreateOffer(options: OfferOptions) : Result<SessionDescription, WebRtcError> =
        match signalingState with
        | Closed -> Error (InvalidState "Cannot CreateOffer in Closed state")
        | HaveRemoteOffer | HaveLocalPrAnswer | HaveRemotePrAnswer ->
            Error (InvalidState $"Cannot CreateOffer in state {signalingState}")
        | Stable | HaveLocalOffer ->
            let offerIce =
                if options.IceRestart then JsepConfig.generateIceCredentials ()
                else localIce

            let mutable used = usedMidSet ()
            let sections =
                slots
                |> List.map (fun slot ->
                    match slot with
                    | TransceiverSlot t ->
                        let mid =
                            match t.Mid with
                            | Some m -> m
                            | None ->
                                let m = allocMid used
                                used <- Set.add m used
                                m
                        let codecs =
                            if not (List.isEmpty t.CodecPreferences) then t.CodecPreferences
                            elif not (List.isEmpty t.NegotiatedCodecs) then t.NegotiatedCodecs
                            else defaultCodecsFor t.Kind []
                        let hasRtx = codecs |> List.exists (fun c -> c.Name.Equals("rtx", StringComparison.OrdinalIgnoreCase))
                        let ssrc =
                            match t.Ssrc with
                            | Some s -> Some s
                            | None when not t.Stopped && (t.Direction = SendRecv || t.Direction = SendOnly) ->
                                Some (allocSsrc ())
                            | None -> None
                        let rtxSsrc =
                            match t.RtxSsrc with
                            | Some r -> Some r
                            | None when hasRtx && Option.isSome ssrc -> Some (allocSsrc ())
                            | None -> None
                        let msids =
                            match t.LocalStreamIds, t.LocalTrackId with
                            | [], Some tid -> [ ("-", Some tid) ]
                            | sids, tidOpt -> sids |> List.map (fun sid -> (sid, tidOpt))
                        buildMediaSection
                            offerIce t.Kind t.Port mid "actpass" (Some t.Direction) codecs
                            config.SupportedExtmaps msids ssrc rtxSsrc None None t.Stopped

                    | DataChannelSlot dc ->
                        let mid =
                            match dc.Mid with
                            | Some m -> m
                            | None ->
                                let m = allocMid used
                                used <- Set.add m used
                                m
                        buildMediaSection
                            offerIce Application dc.Port mid "actpass" None [] [] [] None None
                            (Some dc.SctpPort) (Some dc.MaxMessageSize) dc.Stopped)

            let sdpText = SdpCodec.serialize (buildParsedSdp offerIce sections)
            Ok { Type = Offer; Sdp = sdpText }

    member _.CreateAnswer() : Result<SessionDescription, WebRtcError> =
        match signalingState with
        | Closed -> Error (InvalidState "Cannot CreateAnswer in Closed state")
        | Stable | HaveLocalOffer | HaveRemotePrAnswer ->
            Error (InvalidState $"Cannot CreateAnswer in state {signalingState}")
        | HaveRemoteOffer | HaveLocalPrAnswer ->
            let answerIce =
                if remoteIceRestarted then JsepConfig.generateIceCredentials ()
                else localIce

            let remoteOfferSections = lastRemoteOfferSections
            let sections =
                remoteOfferSections
                |> List.mapi (fun idx rm ->
                    let rmMid = rm.Mid |> Option.defaultValue (string idx)
                    let setup = JsepCodecHelper.negotiateAnswerSetup rm.Setup
                    let matchedSlot =
                        findSlotByMid rmMid
                        |> Option.orElseWith (fun () ->
                            if idx < slots.Length then Some slots.[idx] else None)

                    match rm.Kind with
                    | Application ->
                        let stopped =
                            rm.Port = 0 ||
                            match matchedSlot with
                            | Some (DataChannelSlot dc) -> dc.Stopped
                            | _ -> false
                        let sctpPort = rm.SctpPort |> Option.defaultValue config.SctpPort
                        let maxMsg = rm.MaxMessageSize |> Option.defaultValue config.MaxMessageSize
                        buildMediaSection
                            answerIce Application config.ConnectionPort rmMid setup None [] [] [] None None
                            (Some sctpPort) (Some maxMsg) stopped

                    | kind ->
                        let remoteCodecs = JsepCodecHelper.extractMediaCodecs rm
                        let remoteDir =
                            rm.Direction
                            |> Option.bind TransceiverDirection.ofSdpString
                            |> Option.defaultValue SendRecv

                        match matchedSlot with
                        | Some (TransceiverSlot t) ->
                            let stopped = rm.Port = 0 || t.Stopped
                            let localPrefs = defaultCodecsFor kind t.CodecPreferences
                            let negotiated =
                                if stopped then []
                                else JsepCodecHelper.intersectCodecs remoteCodecs localPrefs
                            let extmaps = JsepCodecHelper.intersectExtmaps rm.Extmaps config.SupportedExtmaps
                            let ansDir =
                                if stopped then Inactive
                                else TransceiverDirection.negotiateAnswer remoteDir t.Direction
                            let hasRtx = negotiated |> List.exists (fun c -> c.Name.Equals("rtx", StringComparison.OrdinalIgnoreCase))
                            let sends = not stopped && (ansDir = SendRecv || ansDir = SendOnly)
                            let ssrc =
                                if sends then t.Ssrc |> Option.orElseWith (fun () -> Some (allocSsrc ()))
                                else None
                            let rtxSsrc =
                                if sends && hasRtx then t.RtxSsrc |> Option.orElseWith (fun () -> Some (allocSsrc ()))
                                else None
                            let msids =
                                match t.LocalStreamIds, t.LocalTrackId with
                                | [], Some tid -> [ ("-", Some tid) ]
                                | sids, tidOpt -> sids |> List.map (fun sid -> (sid, tidOpt))
                            buildMediaSection
                                answerIce kind config.ConnectionPort rmMid setup (Some ansDir) negotiated
                                extmaps msids ssrc rtxSsrc None None stopped
                        | _ ->
                            let stopped = rm.Port = 0
                            let localPrefs = defaultCodecsFor kind []
                            let negotiated = if stopped then [] else JsepCodecHelper.intersectCodecs remoteCodecs localPrefs
                            let extmaps = JsepCodecHelper.intersectExtmaps rm.Extmaps config.SupportedExtmaps
                            let ansDir = if stopped then Inactive else TransceiverDirection.negotiateAnswer remoteDir RecvOnly
                            buildMediaSection
                                answerIce kind config.ConnectionPort rmMid setup (Some ansDir) negotiated
                                extmaps [] None None None None stopped)

            let sdpText = SdpCodec.serialize (buildParsedSdp answerIce sections)
            Ok { Type = Answer; Sdp = sdpText }

    member _.SetLocalDescription(desc: SessionDescription) : Result<unit, WebRtcError> =
        match signalingState, desc.Type with
        | Closed, _ -> Error (InvalidState "JsepSession is Closed")
        | (HaveLocalOffer | HaveLocalPrAnswer), Rollback ->
            restoreSnapshot ()
            pendingLocal <- None
            pendingRemote <- None
            signalingState <- Stable
            Ok ()
        | _, Rollback ->
            Error (InvalidState $"Cannot rollback local description in state {signalingState}")
        | (Stable | HaveLocalOffer), Offer ->
            if signalingState = Stable then saveSnapshot ()
            let parsed = SdpCodec.parse desc.Sdp
            // Commit provisional mids/ssrcs to matching slots
            let mutable used = usedMidSet ()
            for i, m in List.indexed parsed.MediaSections do
                let mid = m.Mid |> Option.defaultWith (fun () -> allocMid used)
                used <- Set.add mid used
                let targetSlot =
                    findSlotByMid mid
                    |> Option.orElseWith (fun () ->
                        slots
                        |> List.tryFind (function
                            | TransceiverSlot t -> t.Kind = m.Kind && Option.isNone t.Mid && not t.Stopped
                            | DataChannelSlot dc -> m.Kind = Application && Option.isNone dc.Mid && not dc.Stopped))
                    |> Option.orElseWith (fun () -> if i < slots.Length then Some slots.[i] else None)
                match targetSlot with
                | Some (TransceiverSlot t) ->
                    t.Mid <- Some mid
                    if m.Port = 0 then
                        t.Stopped <- true
                        t.Port <- 0
                    match m.Ssrcs with
                    | (primary, _) :: _ -> t.Ssrc <- Some primary
                    | [] -> ()
                    match m.SsrcGroups |> List.tryFind (fun (sem, _) -> sem.Equals("FID", StringComparison.OrdinalIgnoreCase)) with
                    | Some (_, [ _; rtx ]) -> t.RtxSsrc <- Some rtx
                    | _ -> ()
                | Some (DataChannelSlot dc) ->
                    dc.Mid <- Some mid
                    if m.Port = 0 then
                        dc.Stopped <- true
                        dc.Port <- 0
                | None -> ()
            match SdpCodec.getIceCredentials parsed with
            | Some creds -> localIce <- creds
            | None -> ()
            pendingLocal <- Some desc
            signalingState <- HaveLocalOffer
            Ok ()
        | (HaveRemoteOffer | HaveLocalPrAnswer), PrAnswer ->
            pendingLocal <- Some desc
            signalingState <- HaveLocalPrAnswer
            Ok ()
        | (HaveRemoteOffer | HaveLocalPrAnswer), Answer ->
            let parsed = SdpCodec.parse desc.Sdp
            for i, m in List.indexed parsed.MediaSections do
                let mid = m.Mid |> Option.defaultValue (string i)
                match findSlotByMid mid with
                | Some (TransceiverSlot t) ->
                    if m.Port = 0 then
                        t.Stopped <- true
                        t.Port <- 0
                        t.CurrentDirection <- Some Inactive
                    else
                        let dir =
                            m.Direction
                            |> Option.bind TransceiverDirection.ofSdpString
                            |> Option.defaultValue Inactive
                        t.CurrentDirection <- Some dir
                    t.NegotiatedCodecs <- JsepCodecHelper.extractMediaCodecs m
                    match m.Ssrcs with
                    | (primary, _) :: _ -> t.Ssrc <- Some primary
                    | [] -> ()
                    match m.SsrcGroups |> List.tryFind (fun (sem, _) -> sem.Equals("FID", StringComparison.OrdinalIgnoreCase)) with
                    | Some (_, [ _; rtx ]) -> t.RtxSsrc <- Some rtx
                    | _ -> ()
                | Some (DataChannelSlot dc) ->
                    if m.Port = 0 then
                        dc.Stopped <- true
                        dc.Port <- 0
                | None -> ()
            match SdpCodec.getIceCredentials parsed with
            | Some creds -> localIce <- creds
            | None -> ()
            remoteIceRestarted <- false
            currentLocal <- Some desc
            currentRemote <- pendingRemote |> Option.orElse currentRemote
            pendingLocal <- None
            pendingRemote <- None
            rollbackSnapshot <- None
            signalingState <- Stable
            Ok ()
        | _ ->
            Error (InvalidState $"Invalid SetLocalDescription({desc.Type}) in state {signalingState}")

    member _.SetRemoteDescription(desc: SessionDescription) : Result<unit, WebRtcError> =
        match signalingState, desc.Type with
        | Closed, _ -> Error (InvalidState "JsepSession is Closed")
        | (HaveRemoteOffer | HaveRemotePrAnswer), Rollback ->
            restoreSnapshot ()
            pendingLocal <- None
            pendingRemote <- None
            signalingState <- Stable
            Ok ()
        | _, Rollback ->
            Error (InvalidState $"Cannot rollback remote description in state {signalingState}")
        | (Stable | HaveRemoteOffer), Offer ->
            if signalingState = Stable then saveSnapshot ()
            let parsed = SdpCodec.parse desc.Sdp
            let newRemoteIce = SdpCodec.getIceCredentials parsed
            match remoteIce, newRemoteIce with
            | Some prev, Some curr when prev.Ufrag <> curr.Ufrag || prev.Pwd <> curr.Pwd ->
                remoteIceRestarted <- true
            | _ -> ()
            match newRemoteIce with
            | Some curr -> remoteIce <- Some curr
            | None -> ()
            match SdpCodec.getFingerprint parsed with
            | Some fp -> remoteFingerprint <- Some fp
            | None -> ()

            lastRemoteOfferSections <- parsed.MediaSections

            for i, m in List.indexed parsed.MediaSections do
                let mid = m.Mid |> Option.defaultValue (string i)
                let remoteStreamIds = m.Msids |> List.map fst |> List.distinct
                let remoteTrackId = m.Msids |> List.tryPick snd
                let remoteSsrc = m.Ssrcs |> List.tryHead |> Option.map fst
                let remoteRtxSsrc =
                    m.SsrcGroups
                    |> List.tryPick (fun (sem, ssrcs) ->
                        if sem.Equals("FID", StringComparison.OrdinalIgnoreCase) && ssrcs.Length >= 2 then
                            Some ssrcs.[1]
                        else None)

                let existing =
                    findSlotByMid mid
                    |> Option.orElseWith (fun () ->
                        // Associate an unassociated local transceiver of same kind
                        slots
                        |> List.tryFind (function
                            | TransceiverSlot t -> t.Kind = m.Kind && Option.isNone t.Mid && not t.Stopped
                            | DataChannelSlot dc -> m.Kind = Application && Option.isNone dc.Mid && not dc.Stopped))

                match existing, m.Kind with
                | Some (TransceiverSlot t), _ ->
                    t.Mid <- Some mid
                    if m.Port = 0 then
                        t.Stopped <- true
                        t.Port <- 0
                    t.RemoteStreamIds <- remoteStreamIds
                    t.RemoteTrackId <- remoteTrackId
                    if Option.isNone t.Ssrc then t.Ssrc <- remoteSsrc
                    if Option.isNone t.RtxSsrc then t.RtxSsrc <- remoteRtxSsrc
                | Some (DataChannelSlot dc), Application ->
                    dc.Mid <- Some mid
                    if m.Port = 0 then
                        dc.Stopped <- true
                        dc.Port <- 0
                    match m.SctpPort with Some p -> dc.SctpPort <- p | None -> ()
                    match m.MaxMessageSize with Some sz -> dc.MaxMessageSize <- sz | None -> ()
                | None, Application ->
                    let dc = {
                        Mid = Some mid
                        SctpPort = m.SctpPort |> Option.defaultValue config.SctpPort
                        MaxMessageSize = m.MaxMessageSize |> Option.defaultValue config.MaxMessageSize
                        Stopped = (m.Port = 0)
                        Port = if m.Port = 0 then 0 else config.ConnectionPort
                    }
                    slots <- slots @ [ DataChannelSlot dc ]
                | None, kind ->
                    let t = {
                        Mid = Some mid
                        Kind = kind
                        Direction = if m.Port = 0 then Inactive else RecvOnly
                        CurrentDirection = None
                        LocalTrackId = None
                        LocalStreamIds = []
                        RemoteTrackId = remoteTrackId
                        RemoteStreamIds = remoteStreamIds
                        CodecPreferences = []
                        NegotiatedCodecs = JsepCodecHelper.extractMediaCodecs m
                        Ssrc = remoteSsrc
                        RtxSsrc = remoteRtxSsrc
                        Stopped = (m.Port = 0)
                        Port = if m.Port = 0 then 0 else config.ConnectionPort
                    }
                    slots <- slots @ [ TransceiverSlot t ]
                | Some (DataChannelSlot _), _ -> ()

            pendingRemote <- Some desc
            signalingState <- HaveRemoteOffer
            Ok ()
        | (HaveLocalOffer | HaveRemotePrAnswer), PrAnswer ->
            let parsed = SdpCodec.parse desc.Sdp
            match SdpCodec.getIceCredentials parsed with
            | Some curr -> remoteIce <- Some curr
            | None -> ()
            match SdpCodec.getFingerprint parsed with
            | Some fp -> remoteFingerprint <- Some fp
            | None -> ()
            pendingRemote <- Some desc
            signalingState <- HaveRemotePrAnswer
            Ok ()
        | (HaveLocalOffer | HaveRemotePrAnswer), Answer ->
            let parsed = SdpCodec.parse desc.Sdp
            match SdpCodec.getIceCredentials parsed with
            | Some curr -> remoteIce <- Some curr
            | None -> ()
            match SdpCodec.getFingerprint parsed with
            | Some fp -> remoteFingerprint <- Some fp
            | None -> ()

            for i, m in List.indexed parsed.MediaSections do
                let mid = m.Mid |> Option.defaultValue (string i)
                let remoteStreamIds = m.Msids |> List.map fst |> List.distinct
                let remoteTrackId = m.Msids |> List.tryPick snd
                match findSlotByMid mid with
                | Some (TransceiverSlot t) ->
                    if m.Port = 0 then
                        t.Stopped <- true
                        t.Port <- 0
                        t.CurrentDirection <- Some Inactive
                    else
                        let ansDir =
                            m.Direction
                            |> Option.bind TransceiverDirection.ofSdpString
                            |> Option.defaultValue Inactive
                        t.CurrentDirection <- Some (TransceiverDirection.flipForOfferer ansDir)
                    t.NegotiatedCodecs <- JsepCodecHelper.extractMediaCodecs m
                    t.RemoteStreamIds <- remoteStreamIds
                    t.RemoteTrackId <- remoteTrackId
                | Some (DataChannelSlot dc) ->
                    if m.Port = 0 then
                        dc.Stopped <- true
                        dc.Port <- 0
                | None -> ()

            currentRemote <- Some desc
            currentLocal <- pendingLocal |> Option.orElse currentLocal
            pendingLocal <- None
            pendingRemote <- None
            rollbackSnapshot <- None
            signalingState <- Stable
            Ok ()
        | _ ->
            Error (InvalidState $"Invalid SetRemoteDescription({desc.Type}) in state {signalingState}")

    member _.Close() =
        signalingState <- Closed
        for slot in slots do
            match slot with
            | TransceiverSlot t ->
                t.Stopped <- true
                t.Direction <- Inactive
                t.CurrentDirection <- Some Inactive
            | DataChannelSlot dc ->
                dc.Stopped <- true
                dc.Port <- 0
