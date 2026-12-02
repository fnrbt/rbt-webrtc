namespace Rbt.WebRtc.Sdp

open System
open System.Text
open System.Text.RegularExpressions
open Rbt.WebRtc
open Rbt.WebRtc.Rtp

type SdpMediaSection = {
    Kind: MediaKind
    Port: int
    Protocol: string
    PayloadTypes: int list
    IceUfrag: string option
    IcePwd: string option
    Fingerprint: DtlsFingerprint option
    Setup: string option
    Mid: string option
    Ssrcs: (uint32 * string option) list
    SsrcGroups: (string * uint32 list) list
    RtpMaps: Map<int, string * int>
    Fmtps: Map<int, string>
    RtcpFb: Map<int, string list>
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
    IceUfrag: string option
    IcePwd: string option
    Fingerprint: DtlsFingerprint option
    Groups: (string * string list) list
    MediaSections: SdpMediaSection list
}

module SdpCodec =
    let private parseMediaLine (line: string) =
        let parts = line.Split(' ')
        if parts.Length >= 4 then
            let kind =
                match parts.[0].[2..] with
                | "audio" -> Audio
                | "application" -> Application
                | _ -> Video
            let port = Int32.Parse(parts.[1])
            let protocol = parts.[2]
            let pts = parts.[3..] |> Array.choose (fun s ->
                match Int32.TryParse(s) with
                | true, v -> Some v
                | _ -> None) |> Array.toList
            Some (kind, port, protocol, pts)
        else None

    let private parseAttribute (line: string) =
        let colonIdx = line.IndexOf(':')
        if colonIdx > 0 then
            (line.[2..colonIdx-1], line.[colonIdx+1..])
        else
            (line.[2..], "")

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
        let parts = value.Split(' ')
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
        let parts = value.Split(' ')
        if parts.Length >= 2 then
            match Int32.TryParse(parts.[0]) with
            | true, pt ->
                let codecParts = parts.[1].Split('/')
                if codecParts.Length >= 2 then
                    match Int32.TryParse(codecParts.[1]) with
                    | true, rate -> Some (pt, (codecParts.[0], rate))
                    | _ -> None
                else None
            | _ -> None
        else None

    let private parseExtmap (value: string) =
        let parts = value.Split(' ', 2)
        if parts.Length >= 2 then
            let idParts = parts.[0].Split('/')
            match Int32.TryParse(idParts.[0]) with
            | true, id -> Some (id, parts.[1])
            | _ -> None
        else None

    let private parseRid (value: string) =
        let parts = value.Split(' ', 2)
        if parts.Length >= 2 then
            Some (parts.[0], parts.[1])
        else None

    let parse (sdp: string) : ParsedSdp =
        let lines = sdp.Split([| '\r'; '\n' |], StringSplitOptions.RemoveEmptyEntries)

        let mutable version = 0
        let mutable origin = ""
        let mutable sessionName = ""
        let mutable timing = ""
        let mutable globalIceUfrag = None
        let mutable globalIcePwd = None
        let mutable globalFingerprint = None
        let mutable groups = []
        let mutable mediaSections = []
        let mutable currentMedia: SdpMediaSection option = None

        let flushMedia () =
            match currentMedia with
            | Some m -> mediaSections <- mediaSections @ [m]
            | None -> ()

        for line in lines do
            if line.StartsWith("v=") then
                version <- Int32.Parse(line.[2..])
            elif line.StartsWith("o=") then
                origin <- line.[2..]
            elif line.StartsWith("s=") then
                sessionName <- line.[2..]
            elif line.StartsWith("t=") then
                timing <- line.[2..]
            elif line.StartsWith("m=") then
                flushMedia()
                match parseMediaLine line with
                | Some (kind, port, protocol, pts) ->
                    currentMedia <- Some {
                        Kind = kind
                        Port = port
                        Protocol = protocol
                        PayloadTypes = pts
                        IceUfrag = None
                        IcePwd = None
                        Fingerprint = None
                        Setup = None
                        Mid = None
                        Ssrcs = []
                        SsrcGroups = []
                        RtpMaps = Map.empty
                        Fmtps = Map.empty
                        RtcpFb = Map.empty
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
                        | "fingerprint" ->
                            let parts = value.Split(' ', 2)
                            if parts.Length = 2 then
                                { m with Fingerprint = Some { Algorithm = parts.[0]; Value = parts.[1] } }
                            else m
                        | "setup" -> { m with Setup = Some value }
                        | "mid" -> { m with Mid = Some value }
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
                            | Some (pt, codec) -> { m with RtpMaps = Map.add pt codec m.RtpMaps }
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
                                match Int32.TryParse(parts.[0]) with
                                | true, pt ->
                                    let fb = if parts.Length = 2 then parts.[1] else ""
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
                    | "fingerprint" ->
                        let parts = value.Split(' ', 2)
                        if parts.Length = 2 then
                            globalFingerprint <- Some { Algorithm = parts.[0]; Value = parts.[1] }
                    | "group" ->
                        let parts = value.Split(' ')
                        if parts.Length >= 2 then
                            groups <- groups @ [(parts.[0], parts.[1..] |> Array.toList)]
                    | _ -> ()

        flushMedia()

        {
            Version = version
            Origin = origin
            SessionName = sessionName
            Timing = timing
            IceUfrag = globalIceUfrag
            IcePwd = globalIcePwd
            Fingerprint = globalFingerprint
            Groups = groups
            MediaSections = mediaSections
        }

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
                        sb.AppendLine($"a=rtpmap:{pt} {codec}/{rate}") |> ignore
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
