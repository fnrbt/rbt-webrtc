namespace Rbt.WebRtc.Rtp

open System
open Rbt.WebRtc

/// RFC 7741 VP8 RTP packetizer: prepends the VP8 payload descriptor (with `S=1`
/// on the first packet of a frame and optional PictureID extension), fragments
/// frames across MTU boundaries, and sets the RTP Marker bit on the last packet.
module Vp8Packetizer =
    [<Literal>]
    let DefaultMtu = 1100

    let private writeDescriptor (isFirst: bool) (pictureId: uint16 option) : byte array =
        let sFlag = if isFirst then 0x10uy else 0x00uy
        match pictureId with
        | None ->
            [| sFlag |]
        | Some pid ->
            let pid15 = pid &&& 0x7FFFus
            if pid15 < 128us then
                [| 0x80uy ||| sFlag; 0x80uy; byte pid15 |]
            else
                [| 0x80uy ||| sFlag; 0x80uy; 0x80uy ||| byte (pid15 >>> 8); byte pid15 |]

    /// Packetize one raw VP8 frame into `(payload, marker)` pairs.
    let packetizePayloads (mtu: int) (pictureId: uint16 option) (frame: byte array) : (byte array * bool) list =
        if isNull frame || frame.Length = 0 then []
        else
            let descSample = writeDescriptor true pictureId
            let maxChunk = mtu - descSample.Length
            if maxChunk < 1 then
                invalidArg (nameof mtu) "MTU too small for VP8 payload descriptor"

            let pkts = ResizeArray<byte array>()
            let mutable off = 0
            while off < frame.Length do
                let isFirst = off = 0
                let desc = writeDescriptor isFirst pictureId
                let len = min maxChunk (frame.Length - off)
                let p = Array.zeroCreate<byte> (desc.Length + len)
                Array.blit desc 0 p 0 desc.Length
                Array.blit frame off p desc.Length len
                pkts.Add(p)
                off <- off + len

            let count = pkts.Count
            [ for i in 0 .. count - 1 -> pkts.[i], (i = count - 1) ]

/// Stateful VP8 RTP packetizer tracking sequence number and optional 15-bit PictureID.
type Vp8Packetizer(?mtu: int, ?payloadType: PayloadType, ?ssrc: Ssrc, ?initialSeq: uint16, ?usePictureId: bool, ?initialPictureId: uint16) =
    let mtuVal = defaultArg mtu Vp8Packetizer.DefaultMtu
    let ptVal = defaultArg payloadType (PayloadType.Create 96uy)
    let ssrcVal = defaultArg ssrc (Ssrc.Create 0u)
    let trackPicId = defaultArg usePictureId false
    let mutable seq = defaultArg initialSeq 0us
    let mutable pictureId = (defaultArg initialPictureId 0us) &&& 0x7FFFus

    do
        if mtuVal < 5 then invalidArg "mtu" "MTU must be at least 5 bytes"

    member _.Mtu = mtuVal
    member _.SequenceNumber = seq
    member _.PictureId = pictureId

    member _.PacketizePayloads(frame: byte array) : (byte array * bool) list =
        let pid = if trackPicId then Some pictureId else None
        let res = Vp8Packetizer.packetizePayloads mtuVal pid frame
        if trackPicId && not (List.isEmpty res) then
            pictureId <- (pictureId + 1us) &&& 0x7FFFus
        res

    member this.Packetize(frame: byte array, timestamp: uint32, ?twccExtId: int) : RtpPacket list =
        [
            for (payload, marker) in this.PacketizePayloads(frame) do
                let pkt = RtpPacket.create ptVal ssrcVal seq timestamp marker twccExtId payload
                seq <- seq + 1us
                yield pkt
        ]
