namespace Rbt.WebRtc.Rtp

open System
open Rbt.WebRtc
open Rbt.WebRtc.Rtp

type RtpExtensionId =
    | AudioLevel = 1uy
    | TransportCc = 2uy
    | Mid = 3uy
    | Rid = 4uy
    | RepairedRid = 5uy
    | VideoOrientation = 6uy
    | PlayoutDelay = 7uy

type RtpExtension =
    | AudioLevel of vad: bool * level: byte
    | TransportCc of sequenceNumber: uint16
    | Mid of string
    | Rid of string
    | RepairedRid of string
    | VideoOrientation of byte
    | PlayoutDelay of minDelay: uint16 * maxDelay: uint16
    | Unknown of id: byte * data: byte array

module RtpExtensionParser =
    let parseOneByte (data: ReadOnlySpan<byte>) : RtpExtension list =
        let mutable offset = 0
        let mutable extensions = []

        while offset < data.Length do
            let b = data.[offset]
            if b = 0uy then
                offset <- offset + 1
            else
                let id = (b &&& 0xF0uy) >>> 4
                let len = int (b &&& 0x0Fuy) + 1

                if offset + 1 + len <= data.Length then
                    let extData = data.Slice(offset + 1, len)

                    let ext =
                        match LanguagePrimitives.EnumOfValue<byte, RtpExtensionId> id with
                        | RtpExtensionId.AudioLevel when len >= 1 ->
                            let vad = (extData.[0] &&& 0x80uy) <> 0uy
                            let level = extData.[0] &&& 0x7Fuy
                            AudioLevel (vad, level)
                        | RtpExtensionId.TransportCc when len >= 2 ->
                            let seq = (uint16 extData.[0] <<< 8) ||| uint16 extData.[1]
                            TransportCc seq
                        | RtpExtensionId.Mid ->
                            Mid (System.Text.Encoding.UTF8.GetString(extData))
                        | RtpExtensionId.Rid ->
                            Rid (System.Text.Encoding.UTF8.GetString(extData))
                        | RtpExtensionId.RepairedRid ->
                            RepairedRid (System.Text.Encoding.UTF8.GetString(extData))
                        | RtpExtensionId.VideoOrientation when len >= 1 ->
                            VideoOrientation extData.[0]
                        | RtpExtensionId.PlayoutDelay when len >= 3 ->
                            let minD = (uint16 extData.[0] <<< 4) ||| (uint16 extData.[1] >>> 4)
                            let maxD = (uint16 (extData.[1] &&& 0x0Fuy) <<< 8) ||| uint16 extData.[2]
                            PlayoutDelay (minD, maxD)
                        | _ ->
                            Unknown (id, extData.ToArray())

                    extensions <- ext :: extensions

                offset <- offset + 1 + len

        List.rev extensions

    let parseTwoByte (data: ReadOnlySpan<byte>) : RtpExtension list =
        let mutable offset = 0
        let mutable extensions = []

        while offset + 2 <= data.Length do
            let id = data.[offset]
            let len = int data.[offset + 1]

            if id = 0uy then
                offset <- offset + 1
            elif offset + 2 + len <= data.Length then
                let extData = data.Slice(offset + 2, len)
                extensions <- Unknown (id, extData.ToArray()) :: extensions
                offset <- offset + 2 + len
            else
                offset <- data.Length

        List.rev extensions

type ParsedRtpPacket = {
    Header: RtpHeader
    Extensions: RtpExtension list
    Payload: ReadOnlyMemory<byte>
    Raw: ReadOnlyMemory<byte>
}

module RtpParser =
    let OneByteProfle = 0xBEDEus
    let TwoByteProfile = 0x1000us

    let parse (data: ReadOnlyMemory<byte>) : Result<ParsedRtpPacket, WebRtcError> =
        match RtpHeader.parse (data.Span) with
        | Error e -> Error e
        | Ok (header, headerLen) ->
            let extensions =
                match header.ExtensionProfile, header.ExtensionData with
                | Some profile, Some extData when profile = OneByteProfle ->
                    RtpExtensionParser.parseOneByte (extData.AsSpan())
                | Some profile, Some extData when (profile &&& 0xFFF0us) = TwoByteProfile ->
                    RtpExtensionParser.parseTwoByte (extData.AsSpan())
                | _ -> []

            Ok {
                Header = header
                Extensions = extensions
                Payload = data.Slice(headerLen)
                Raw = data
            }

    let getMid (packet: ParsedRtpPacket) =
        packet.Extensions
        |> List.tryPick (function Mid m -> Some m | _ -> None)

    let getRid (packet: ParsedRtpPacket) =
        packet.Extensions
        |> List.tryPick (function Rid r -> Some r | _ -> None)

    let getRepairedRid (packet: ParsedRtpPacket) =
        packet.Extensions
        |> List.tryPick (function RepairedRid r -> Some r | _ -> None)

    let getTransportCc (packet: ParsedRtpPacket) =
        packet.Extensions
        |> List.tryPick (function TransportCc seq -> Some seq | _ -> None)

    let getAudioLevel (packet: ParsedRtpPacket) =
        packet.Extensions
        |> List.tryPick (function AudioLevel (vad, level) -> Some (vad, level) | _ -> None)

    let isKeyframe (packet: ParsedRtpPacket) (codec: Codec) =
        if packet.Payload.Length = 0 then false
        else
            let payload = packet.Payload.Span
            match codec with
            | Codec.VP8 ->
                payload.Length > 0 &&
                (payload.[0] &&& 0x01uy) = 0uy &&
                payload.Length > 3 &&
                payload.[3] = 0x9Duy &&
                payload.[4] = 0x01uy &&
                payload.[5] = 0x2Auy
            | Codec.VP9 ->
                payload.Length > 0 &&
                let b = payload.[0]
                let p = (b &&& 0x40uy) <> 0uy
                not p
            | Codec.H264 ->
                payload.Length > 0 &&
                let nalType = payload.[0] &&& 0x1Fuy
                nalType = 7uy || nalType = 5uy
            | Codec.Opus -> false
            | Codec.Unknown _ -> false
