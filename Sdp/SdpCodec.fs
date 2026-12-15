namespace Rbt.WebRtc.Sdp

open System
open System.Text
open Rbt.WebRtc

type SdpCandidate = {
    Foundation: string
    Component: int
    Transport: string
    Priority: uint32
    Address: string
    Port: int
    CandidateType: string
    RelatedAddress: string option
    RelatedPort: int option
    Raw: string
}

type SdpMediaSection = {
    Kind: MediaKind
    Port: int
    Protocol: string
    PayloadTypes: int list
    MediaFormats: string list
    ConnectionAddress: string option
    IceUfrag: string option
    IcePwd: string option
    IceLite: bool
    IceOptions: string list
    Fingerprint: DtlsFingerprint option
    Setup: string option
    Mid: string option
    Msids: (string * string option) list
    Candidates: SdpCandidate list
    EndOfCandidates: bool
    SctpPort: int option
    MaxMessageSize: int option
    BundleOnly: bool
    RtcpMux: bool
    RtcpRsize: bool
    Ssrcs: (uint32 * string option) list
    SsrcGroups: (string * uint32 list) list
    RtpMaps: Map<int, string * int>
    RtpMapChannels: Map<int, int>
    Fmtps: Map<int, string>
    RtcpFb: Map<int, string list>
    WildcardRtcpFb: string list
    Extmaps: (int * string) list
    Direction: string option
    Rids: (string * string) list
    SimulcastDir: string option
    SimulcastRids: string list
}

type ParsedSdp = {
    Version: int
    Origin: string
    SessionName: string
    Timing: string
    ConnectionAddress: string option
    IceUfrag: string option
    IcePwd: string option
    IceLite: bool
    IceOptions: string list
    Fingerprint: DtlsFingerprint option
    Setup: string option
    Direction: string option
    EndOfCandidates: bool
    Candidates: SdpCandidate list
    Extmaps: (int * string) list
    MsidSemantics: (string * string list) list
    Groups: (string * string list) list
    MediaSections: SdpMediaSection list
}

module SdpCodec =
    let private parseMediaLine (line: string) =
        let parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries)
        if parts.Length >= 4 then
            let kind =
                match parts.[0].[2..].ToLowerInvariant() with
                | "audio" -> Audio
                | "application" -> Application
                | _ -> Video
            let port =
                match Int32.TryParse(parts.[1]) with
                | true, p -> p
                | _ -> 0
            let protocol = parts.[2]
            let formats = parts.[3..] |> Array.toList
            let pts =
                parts.[3..]
                |> Array.choose (fun s ->
                    match Int32.TryParse(s) with
                    | true, v -> Some v
                    | _ -> None)
                |> Array.toList
            Some (kind, port, protocol, pts, formats)
        else None

    let private parseAttribute (line: string) =
        let colonIdx = line.IndexOf(':')
        if colonIdx > 0 then
            (line.[2..colonIdx-1], line.[colonIdx+1..])
        else
            (line.[2..], "")

    let private parseConnectionAddress (line: string) =
        // c=IN IP4 127.0.0.1
        let parts = line.[2..].Split(' ', StringSplitOptions.RemoveEmptyEntries)
        if parts.Length >= 3 then Some parts.[2]
        else None

    let tryParseCandidate (value: string) : SdpCandidate option =
        // value after "a=candidate:", e.g. "1 1 udp 2130706431 192.168.1.1 5000 typ host [raddr x rport y]"
        let raw = if value.StartsWith("candidate:") then value.Substring(10) else value
        let parts = raw.Split(' ', StringSplitOptions.RemoveEmptyEntries)
        if parts.Length >= 8 && parts.[6] = "typ" then
            match Int32.TryParse(parts.[1]), UInt32.TryParse(parts.[3]), Int32.TryParse(parts.[5]) with
            | (true, comp), (true, prio), (true, port) ->
                let mutable raddr = None
                let mutable rport = None
                let mutable i = 8
                while i + 1 < parts.Length do
                    match parts.[i] with
                    | "raddr" -> raddr <- Some parts.[i + 1]; i <- i + 2
                    | "rport" ->
                        match Int32.TryParse(parts.[i + 1]) with
                        | true, rp -> rport <- Some rp
                        | _ -> ()
                        i <- i + 2
                    | _ -> i <- i + 2
                Some {
                    Foundation = parts.[0]
                    Component = comp
                    Transport = parts.[2]
                    Priority = prio
                    Address = parts.[4]
                    Port = port
                    CandidateType = parts.[7]
                    RelatedAddress = raddr
                    RelatedPort = rport
                    Raw = "candidate:" + raw
                }
            | _ -> None
        else None

    let candidateToSdp (c: SdpCandidate) : string =
        let baseStr = $"a=candidate:{c.Foundation} {c.Component} {c.Transport} {c.Priority} {c.Address} {c.Port} typ {c.CandidateType}"
        match c.RelatedAddress, c.RelatedPort with
        | Some ra, Some rp -> $"{baseStr} raddr {ra} rport {rp}"
        | _ -> baseStr

    let private parseMsid (value: string) =
        let parts = value.Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries)
        if parts.Length >= 2 then Some (parts.[0], Some parts.[1])
        elif parts.Length = 1 then Some (parts.[0], None)
        else None

    let private parseSsrcLine (value: string) =
        let parts = value.Split(' ', 2)
        if parts.Length >= 1 then
            match UInt32.TryParse(parts.[0]) with
            | true, ssrc ->
                let cname =
                    if parts.Length >= 2 && parts.[1].StartsWith("cname:") then
                        Some (parts.[1].[6..])
                    else None
                Some (ssrc, cname)
            | _ -> None
        else None

    let private parseSsrcGroup (value: string) =
        let parts = value.Split(' ', StringSplitOptions.RemoveEmptyEntries)
        if parts.Length >= 2 then
            let semantics = parts.[0]
            let ssrcs =
                parts.[1..]
                |> Array.choose (fun s ->
                    match UInt32.TryParse(s) with
                    | true, v -> Some v
                    | _ -> None)
                |> Array.toList
            Some (semantics, ssrcs)
        else None

    let private parseRtpMap (value: string) =
        let parts = value.Split(' ', StringSplitOptions.RemoveEmptyEntries)
        if parts.Length >= 2 then
            match Int32.TryParse(parts.[0]) with
            | true, pt ->
                let codecParts = parts.[1].Split('/')
                if codecParts.Length >= 2 then
                    match Int32.TryParse(codecParts.[1]) with
                    | true, rate ->
                        let channels =
                            if codecParts.Length >= 3 then
                                match Int32.TryParse(codecParts.[2]) with
                                | true, ch -> Some ch
                                | _ -> None
                            else None
                        Some (pt, codecParts.[0], rate, channels)
                    | _ -> None
                else None
            | _ -> None
        else None

    let private parseExtmap (value: string) =
        let parts = value.Split(' ', 2)
        if parts.Length >= 2 then
            let idParts = parts.[0].Split('/')
            match Int32.TryParse(idParts.[0]) with
            | true, id -> Some (id, parts.[1].Trim())
            | _ -> None
        else None

    let private parseRid (value: string) =
        let parts = value.Split(' ', 2)
        if parts.Length >= 2 then
            Some (parts.[0], parts.[1])
        else None

    let parse (sdp: string) : ParsedSdp =
        let lines =
            sdp.Split([| '\r'; '\n' |], StringSplitOptions.RemoveEmptyEntries)
            |> Array.map (fun l -> l.Trim())
            |> Array.filter (fun l -> l.Length > 0)

        let mutable version = 0
        let mutable origin = ""
        let mutable sessionName = ""
        let mutable timing = ""
        let mutable globalConnection = None
        let mutable globalIceUfrag = None
        let mutable globalIcePwd = None
        let mutable globalIceLite = false
        let mutable globalIceOptions = []
        let mutable globalFingerprint = None
        let mutable globalSetup = None
        let mutable globalDirection = None
        let mutable globalEndOfCandidates = false
        let mutable globalCandidates = []
        let mutable globalExtmaps = []
        let mutable msidSemantics = []
        let mutable groups = []
        let mutable mediaSections = []
        let mutable currentMedia: SdpMediaSection option = None

        let applySessionInheritance (m: SdpMediaSection) =
            { m with
                ConnectionAddress = m.ConnectionAddress |> Option.orElse globalConnection
                IceUfrag = m.IceUfrag |> Option.orElse globalIceUfrag
                IcePwd = m.IcePwd |> Option.orElse globalIcePwd
                IceLite = m.IceLite || globalIceLite
                IceOptions = if List.isEmpty m.IceOptions then globalIceOptions else m.IceOptions
                Fingerprint = m.Fingerprint |> Option.orElse globalFingerprint
                Setup = m.Setup |> Option.orElse globalSetup
                Direction = m.Direction |> Option.orElse globalDirection
                EndOfCandidates = m.EndOfCandidates || globalEndOfCandidates
                Candidates = if List.isEmpty m.Candidates then globalCandidates else m.Candidates
                Extmaps = if List.isEmpty m.Extmaps then globalExtmaps else m.Extmaps
            }

        let flushMedia () =
            match currentMedia with
            | Some m -> mediaSections <- mediaSections @ [applySessionInheritance m]
            | None -> ()

        for line in lines do
            if line.StartsWith("v=") then
                match Int32.TryParse(line.[2..]) with
                | true, v -> version <- v
                | _ -> ()
            elif line.StartsWith("o=") then
                origin <- line.[2..]
            elif line.StartsWith("s=") then
                sessionName <- line.[2..]
            elif line.StartsWith("t=") then
                timing <- line.[2..]
            elif line.StartsWith("c=") then
                let addr = parseConnectionAddress line
                match currentMedia with
                | Some m -> currentMedia <- Some { m with ConnectionAddress = addr }
                | None -> globalConnection <- addr
            elif line.StartsWith("m=") then
                flushMedia()
                match parseMediaLine line with
                | Some (kind, port, protocol, pts, formats) ->
                    currentMedia <- Some {
                        Kind = kind
                        Port = port
                        Protocol = protocol
                        PayloadTypes = pts
                        MediaFormats = formats
                        ConnectionAddress = None
                        IceUfrag = None
                        IcePwd = None
                        IceLite = false
                        IceOptions = []
                        Fingerprint = None
                        Setup = None
                        Mid = None
                        Msids = []
                        Candidates = []
                        EndOfCandidates = false
                        SctpPort = None
                        MaxMessageSize = None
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
                | None -> ()
            elif line.StartsWith("a=") then
                let (attr, value) = parseAttribute line
                match currentMedia with
                | Some m ->
                    let updated =
                        match attr with
                        | "ice-ufrag" -> { m with IceUfrag = Some value }
                        | "ice-pwd" -> { m with IcePwd = Some value }
                        | "ice-lite" -> { m with IceLite = true }
                        | "ice-options" ->
                            let opts = value.Split(' ', StringSplitOptions.RemoveEmptyEntries) |> Array.toList
                            { m with IceOptions = m.IceOptions @ opts }
                        | "fingerprint" ->
                            let parts = value.Split(' ', 2)
                            if parts.Length = 2 then
                                { m with Fingerprint = Some { Algorithm = parts.[0]; Value = parts.[1] } }
                            else m
                        | "setup" -> { m with Setup = Some (value.Trim()) }
                        | "mid" -> { m with Mid = Some (value.Trim()) }
                        | "msid" ->
                            match parseMsid value with
                            | Some msid -> { m with Msids = m.Msids @ [msid] }
                            | None -> m
                        | "candidate" ->
                            match tryParseCandidate value with
                            | Some cand -> { m with Candidates = m.Candidates @ [cand] }
                            | None -> m
                        | "end-of-candidates" -> { m with EndOfCandidates = true }
                        | "sctp-port" ->
                            match Int32.TryParse(value.Trim()) with
                            | true, p -> { m with SctpPort = Some p }
                            | _ -> m
                        | "max-message-size" ->
                            match Int32.TryParse(value.Trim()) with
                            | true, sz -> { m with MaxMessageSize = Some sz }
                            | _ -> m
                        | "bundle-only" -> { m with BundleOnly = true }
                        | "rtcp-mux" -> { m with RtcpMux = true }
                        | "rtcp-rsize" -> { m with RtcpRsize = true }
                        | "ssrc" ->
                            match parseSsrcLine value with
                            | Some ssrc -> { m with Ssrcs = m.Ssrcs @ [ssrc] }
                            | None -> m
                        | "ssrc-group" ->
                            match parseSsrcGroup value with
                            | Some group -> { m with SsrcGroups = m.SsrcGroups @ [group] }
                            | None -> m
                        | "rtpmap" ->
                            match parseRtpMap value with
                            | Some (pt, codec, rate, channels) ->
                                let chMap =
                                    match channels with
                                    | Some ch -> Map.add pt ch m.RtpMapChannels
                                    | None -> m.RtpMapChannels
                                { m with
                                    RtpMaps = Map.add pt (codec, rate) m.RtpMaps
                                    RtpMapChannels = chMap }
                            | None -> m
                        | "fmtp" ->
                            let parts = value.Split(' ', 2)
                            if parts.Length = 2 then
                                match Int32.TryParse(parts.[0]) with
                                | true, pt -> { m with Fmtps = Map.add pt parts.[1] m.Fmtps }
                                | _ -> m
                            else m
                        | "rtcp-fb" ->
                            let parts = value.Split(' ', 2)
                            if parts.Length >= 1 then
                                let fb = if parts.Length = 2 then parts.[1].Trim() else ""
                                if parts.[0] = "*" then
                                    { m with WildcardRtcpFb = m.WildcardRtcpFb @ [fb] }
                                else
                                    match Int32.TryParse(parts.[0]) with
                                    | true, pt ->
                                        let existing = Map.tryFind pt m.RtcpFb |> Option.defaultValue []
                                        { m with RtcpFb = Map.add pt (existing @ [fb]) m.RtcpFb }
                                    | _ -> m
                            else m
                        | "extmap" ->
                            match parseExtmap value with
                            | Some ext -> { m with Extmaps = m.Extmaps @ [ext] }
                            | None -> m
                        | "sendrecv" | "sendonly" | "recvonly" | "inactive" ->
                            { m with Direction = Some attr }
                        | "rid" ->
                            match parseRid value with
                            | Some rid -> { m with Rids = m.Rids @ [rid] }
                            | None -> m
                        | "simulcast" ->
                            let parts = value.Split(' ')
                            if parts.Length >= 2 then
                                let dir = parts.[0]
                                let rids = parts.[1].Split(';') |> Array.toList
                                { m with SimulcastDir = Some dir; SimulcastRids = rids }
                            else m
                        | _ -> m
                    currentMedia <- Some updated
                | None ->
                    match attr with
                    | "ice-ufrag" -> globalIceUfrag <- Some value
                    | "ice-pwd" -> globalIcePwd <- Some value
                    | "ice-lite" -> globalIceLite <- true
                    | "ice-options" ->
                        let opts = value.Split(' ', StringSplitOptions.RemoveEmptyEntries) |> Array.toList
                        globalIceOptions <- globalIceOptions @ opts
                    | "fingerprint" ->
                        let parts = value.Split(' ', 2)
                        if parts.Length = 2 then
                            globalFingerprint <- Some { Algorithm = parts.[0]; Value = parts.[1] }
                    | "setup" -> globalSetup <- Some (value.Trim())
                    | "sendrecv" | "sendonly" | "recvonly" | "inactive" ->
                        globalDirection <- Some attr
                    | "end-of-candidates" -> globalEndOfCandidates <- true
                    | "candidate" ->
                        match tryParseCandidate value with
                        | Some cand -> globalCandidates <- globalCandidates @ [cand]
                        | None -> ()
                    | "extmap" ->
                        match parseExtmap value with
                        | Some ext -> globalExtmaps <- globalExtmaps @ [ext]
                        | None -> ()
                    | "msid-semantic" ->
                        let parts = value.Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries)
                        if parts.Length >= 1 then
                            let ids = if parts.Length > 1 then parts.[1..] |> Array.toList else []
                            msidSemantics <- msidSemantics @ [(parts.[0], ids)]
                    | "group" ->
                        let parts = value.Split(' ', StringSplitOptions.RemoveEmptyEntries)
                        if parts.Length >= 2 then
                            groups <- groups @ [(parts.[0], parts.[1..] |> Array.toList)]
                    | _ -> ()

        flushMedia()

        {
            Version = version
            Origin = origin
            SessionName = sessionName
            Timing = timing
            ConnectionAddress = globalConnection
            IceUfrag = globalIceUfrag
            IcePwd = globalIcePwd
            IceLite = globalIceLite
            IceOptions = globalIceOptions
            Fingerprint = globalFingerprint
            Setup = globalSetup
            Direction = globalDirection
            EndOfCandidates = globalEndOfCandidates
            Candidates = globalCandidates
            Extmaps = globalExtmaps
            MsidSemantics = msidSemantics
            Groups = groups
            MediaSections = mediaSections
        }

    let serialize (sdp: ParsedSdp) : string =
        let sb = StringBuilder()
        sb.AppendLine($"v={sdp.Version}") |> ignore
        let origin = if String.IsNullOrEmpty sdp.Origin then $"- {DateTimeOffset.UtcNow.ToUnixTimeSeconds()} 2 IN IP4 127.0.0.1" else sdp.Origin
        let sessName = if String.IsNullOrEmpty sdp.SessionName then "-" else sdp.SessionName
        let timing = if String.IsNullOrEmpty sdp.Timing then "0 0" else sdp.Timing
        sb.AppendLine($"o={origin}") |> ignore
        sb.AppendLine($"s={sessName}") |> ignore
        sb.AppendLine($"t={timing}") |> ignore

        if sdp.IceLite then
            sb.AppendLine("a=ice-lite") |> ignore
        if not (List.isEmpty sdp.IceOptions) then
            let opts = String.concat " " sdp.IceOptions
            sb.AppendLine($"a=ice-options:{opts}") |> ignore
        for (sem, mids) in sdp.Groups do
            if not (List.isEmpty mids) then
                let joined = String.concat " " mids
                sb.AppendLine($"a=group:{sem} {joined}") |> ignore
        for (sem, ids) in sdp.MsidSemantics do
            if List.isEmpty ids then
                sb.AppendLine($"a=msid-semantic: {sem}") |> ignore
            else
                let joined = String.concat " " ids
                sb.AppendLine($"a=msid-semantic: {sem} {joined}") |> ignore

        for m in sdp.MediaSections do
            let kindStr =
                match m.Kind with
                | Audio -> "audio"
                | Video -> "video"
                | Application -> "application"
            let fmts =
                if not (List.isEmpty m.MediaFormats) then String.concat " " m.MediaFormats
                elif not (List.isEmpty m.PayloadTypes) then m.PayloadTypes |> List.map string |> String.concat " "
                elif m.Kind = Application then "webrtc-datachannel"
                else "0"
            sb.AppendLine($"m={kindStr} {m.Port} {m.Protocol} {fmts}") |> ignore

            let connAddr = m.ConnectionAddress |> Option.orElse sdp.ConnectionAddress |> Option.defaultValue "0.0.0.0"
            sb.AppendLine($"c=IN IP4 {connAddr}") |> ignore

            if m.Kind <> Application && m.Port > 0 then
                sb.AppendLine("a=rtcp:9 IN IP4 0.0.0.0") |> ignore

            for c in m.Candidates do
                sb.AppendLine(candidateToSdp c) |> ignore
            if m.EndOfCandidates then
                sb.AppendLine("a=end-of-candidates") |> ignore

            match m.IceUfrag |> Option.orElse sdp.IceUfrag with
            | Some u -> sb.AppendLine($"a=ice-ufrag:{u}") |> ignore
            | None -> ()
            match m.IcePwd |> Option.orElse sdp.IcePwd with
            | Some p -> sb.AppendLine($"a=ice-pwd:{p}") |> ignore
            | None -> ()
            if not (List.isEmpty m.IceOptions) then
                let opts = String.concat " " m.IceOptions
                sb.AppendLine($"a=ice-options:{opts}") |> ignore
            if m.IceLite then
                sb.AppendLine("a=ice-lite") |> ignore

            match m.Fingerprint |> Option.orElse sdp.Fingerprint with
            | Some fp -> sb.AppendLine($"a=fingerprint:{fp.Algorithm} {fp.Value}") |> ignore
            | None -> ()
            match m.Setup |> Option.orElse sdp.Setup with
            | Some s -> sb.AppendLine($"a=setup:{s}") |> ignore
            | None -> ()
            match m.Mid with
            | Some mid -> sb.AppendLine($"a=mid:{mid}") |> ignore
            | None -> ()
            if m.BundleOnly then
                sb.AppendLine("a=bundle-only") |> ignore

            if m.Kind = Application then
                match m.SctpPort with
                | Some p -> sb.AppendLine($"a=sctp-port:{p}") |> ignore
                | None -> ()
                match m.MaxMessageSize with
                | Some sz -> sb.AppendLine($"a=max-message-size:{sz}") |> ignore
                | None -> ()
            else
                for (id, uri) in m.Extmaps do
                    sb.AppendLine($"a=extmap:{id} {uri}") |> ignore
                match m.Direction |> Option.orElse sdp.Direction with
                | Some d -> sb.AppendLine($"a={d}") |> ignore
                | None -> ()
                for (streamId, trackIdOpt) in m.Msids do
                    match trackIdOpt with
                    | Some tid -> sb.AppendLine($"a=msid:{streamId} {tid}") |> ignore
                    | None -> sb.AppendLine($"a=msid:{streamId}") |> ignore
                if m.RtcpMux then
                    sb.AppendLine("a=rtcp-mux") |> ignore
                if m.RtcpRsize then
                    sb.AppendLine("a=rtcp-rsize") |> ignore
                for (rid, dir) in m.Rids do
                    sb.AppendLine($"a=rid:{rid} {dir}") |> ignore
                match m.SimulcastDir with
                | Some dir when not (List.isEmpty m.SimulcastRids) ->
                    let rids = String.concat ";" m.SimulcastRids
                    sb.AppendLine($"a=simulcast:{dir} {rids}") |> ignore
                | _ -> ()

                for pt in m.PayloadTypes do
                    match Map.tryFind pt m.RtpMaps with
                    | Some (codec, rate) ->
                        match Map.tryFind pt m.RtpMapChannels with
                        | Some ch -> sb.AppendLine($"a=rtpmap:{pt} {codec}/{rate}/{ch}") |> ignore
                        | None -> sb.AppendLine($"a=rtpmap:{pt} {codec}/{rate}") |> ignore
                    | None -> ()
                    match Map.tryFind pt m.Fmtps with
                    | Some fmtp -> sb.AppendLine($"a=fmtp:{pt} {fmtp}") |> ignore
                    | None -> ()
                    match Map.tryFind pt m.RtcpFb with
                    | Some fbs ->
                        for fb in fbs do
                            sb.AppendLine($"a=rtcp-fb:{pt} {fb}") |> ignore
                    | None -> ()
                for fb in m.WildcardRtcpFb do
                    sb.AppendLine($"a=rtcp-fb:* {fb}") |> ignore

                for (sem, ssrcs) in m.SsrcGroups do
                    let joined = ssrcs |> List.map string |> String.concat " "
                    sb.AppendLine($"a=ssrc-group:{sem} {joined}") |> ignore
                for (ssrc, cnameOpt) in m.Ssrcs do
                    match cnameOpt with
                    | Some cname -> sb.AppendLine($"a=ssrc:{ssrc} cname:{cname}") |> ignore
                    | None -> sb.AppendLine($"a=ssrc:{ssrc}") |> ignore

        sb.ToString()

    let getIceCredentials (sdp: ParsedSdp) : IceCredentials option =
        let ufrag =
            sdp.MediaSections
            |> List.tryPick (fun m -> m.IceUfrag)
            |> Option.orElse sdp.IceUfrag

        let pwd =
            sdp.MediaSections
            |> List.tryPick (fun m -> m.IcePwd)
            |> Option.orElse sdp.IcePwd

        match ufrag, pwd with
        | Some u, Some p -> Some { Ufrag = u; Pwd = p }
        | _ -> None

    let getFingerprint (sdp: ParsedSdp) : DtlsFingerprint option =
        sdp.MediaSections
        |> List.tryPick (fun m -> m.Fingerprint)
        |> Option.orElse sdp.Fingerprint

    /// Extract IPv4 candidate addresses from a raw offer SDP (best-effort).
    /// Used to install TURN permissions for the peer. mDNS (.local) host
    /// candidates fail to parse and are naturally skipped.
    let candidateIpsFromRaw (sdp: string) : System.Net.IPAddress list =
        sdp.Split([| '\n' |])
        |> Array.choose (fun line ->
            let l = line.Trim()
            if l.StartsWith("a=candidate:") then
                let parts = l.Substring(2).Split(' ')
                if parts.Length >= 6 then
                    match System.Net.IPAddress.TryParse(parts.[4]) with
                    | true, ip when ip.AddressFamily = System.Net.Sockets.AddressFamily.InterNetwork -> Some ip
                    | _ -> None
                else None
            else None)
        |> Array.distinct
        |> Array.toList

    let generateAnswer
        (offer: ParsedSdp)
        (localIce: IceCredentials)
        (localFingerprint: DtlsFingerprint)
        (serverIp: string)
        (serverPort: int)
        (extraHostCandidates: (string * int) list)
        (relayAddr: (string * int) option)
        : string =

        // Always advertise the direct host candidate; when a TURN
        // allocation exists, also advertise the relayed address as a
        // lower-priority `relay` candidate. ICE negotiates: it uses the
        // host path when reachable and falls back to the relay otherwise.
        let appendCandidates (sb: StringBuilder) =
            sb.AppendLine($"a=candidate:1 1 udp 2130706431 {serverIp} {serverPort} typ host") |> ignore
            extraHostCandidates
            |> List.distinct
            |> List.iteri (fun i (ip, port) ->
                let foundation = i + 10
                let priority = 2130706430 - i
                sb.AppendLine($"a=candidate:{foundation} 1 udp {priority} {ip} {port} typ host") |> ignore)
            match relayAddr with
            | Some (rip, rport) ->
                sb.AppendLine($"a=candidate:2 1 udp 16777215 {rip} {rport} typ relay raddr {serverIp} rport {serverPort}") |> ignore
            | None -> ()

        let sb = StringBuilder()
        sb.AppendLine("v=0") |> ignore
        sb.AppendLine($"o=- {DateTimeOffset.UtcNow.ToUnixTimeSeconds()} 2 IN IP4 127.0.0.1") |> ignore
        sb.AppendLine("s=-") |> ignore
        sb.AppendLine("t=0 0") |> ignore

        let bundleMids =
            offer.MediaSections
            |> List.choose (fun m -> m.Mid)
            |> String.concat " "

        if not (String.IsNullOrEmpty bundleMids) then
            sb.AppendLine($"a=group:BUNDLE {bundleMids}") |> ignore

        sb.AppendLine("a=msid-semantic: WMS") |> ignore

        for media in offer.MediaSections do
            match media.Kind with
            | Application ->
                // DataChannel: m=application
                sb.AppendLine($"m=application 9 {media.Protocol} webrtc-datachannel") |> ignore
                sb.AppendLine($"c=IN IP4 {serverIp}") |> ignore

                appendCandidates sb

                sb.AppendLine($"a=ice-ufrag:{localIce.Ufrag}") |> ignore
                sb.AppendLine($"a=ice-pwd:{localIce.Pwd}") |> ignore
                sb.AppendLine("a=ice-options:trickle") |> ignore
                sb.AppendLine("a=ice-lite") |> ignore

                sb.AppendLine($"a=fingerprint:{localFingerprint.Algorithm} {localFingerprint.Value}") |> ignore
                sb.AppendLine("a=setup:passive") |> ignore

                match media.Mid with
                | Some mid -> sb.AppendLine($"a=mid:{mid}") |> ignore
                | None -> ()

                sb.AppendLine("a=sctp-port:5000") |> ignore
                sb.AppendLine("a=max-message-size:262144") |> ignore

            | kind ->
                // Audio/Video: m=audio/video
                let kindStr = match kind with Audio -> "audio" | _ -> "video"
                let pts = media.PayloadTypes |> List.map string |> String.concat " "
                sb.AppendLine($"m={kindStr} 9 UDP/TLS/RTP/SAVPF {pts}") |> ignore
                sb.AppendLine($"c=IN IP4 {serverIp}") |> ignore
                sb.AppendLine("a=rtcp:9 IN IP4 0.0.0.0") |> ignore

                appendCandidates sb

                sb.AppendLine($"a=ice-ufrag:{localIce.Ufrag}") |> ignore
                sb.AppendLine($"a=ice-pwd:{localIce.Pwd}") |> ignore
                sb.AppendLine("a=ice-options:trickle") |> ignore
                sb.AppendLine("a=ice-lite") |> ignore

                sb.AppendLine($"a=fingerprint:{localFingerprint.Algorithm} {localFingerprint.Value}") |> ignore
                sb.AppendLine("a=setup:passive") |> ignore

                match media.Mid with
                | Some mid -> sb.AppendLine($"a=mid:{mid}") |> ignore
                | None -> ()

                for (id, uri) in media.Extmaps do
                    sb.AppendLine($"a=extmap:{id} {uri}") |> ignore

                let answerDirection =
                    match media.Direction with
                    | Some "sendonly" -> "recvonly"
                    | Some "recvonly" -> "sendonly"
                    | Some "sendrecv" -> "sendrecv"
                    | Some "inactive" -> "inactive"
                    | _ -> "recvonly"
                sb.AppendLine($"a={answerDirection}") |> ignore
                sb.AppendLine("a=rtcp-mux") |> ignore
                sb.AppendLine("a=rtcp-rsize") |> ignore

                // Accept simulcast: mirror the offer's send layers as recv. Without
                // these the browser will not actually transmit the alternate rids.
                if not (List.isEmpty media.SimulcastRids) then
                    for (rid, _) in media.Rids do
                        sb.AppendLine($"a=rid:{rid} recv") |> ignore
                    let rids = String.concat ";" media.SimulcastRids
                    sb.AppendLine($"a=simulcast:recv {rids}") |> ignore

                for pt in media.PayloadTypes do
                    match Map.tryFind pt media.RtpMaps with
                    | Some (codec, rate) ->
                        match Map.tryFind pt media.RtpMapChannels with
                        | Some ch -> sb.AppendLine($"a=rtpmap:{pt} {codec}/{rate}/{ch}") |> ignore
                        | None -> sb.AppendLine($"a=rtpmap:{pt} {codec}/{rate}") |> ignore
                    | None -> ()

                    match Map.tryFind pt media.Fmtps with
                    | Some fmtp ->
                        sb.AppendLine($"a=fmtp:{pt} {fmtp}") |> ignore
                    | None -> ()

                    match Map.tryFind pt media.RtcpFb with
                    | Some fbs ->
                        for fb in fbs do
                            sb.AppendLine($"a=rtcp-fb:{pt} {fb}") |> ignore
                    | None -> ()

        sb.ToString()
