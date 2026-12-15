namespace Rbt.WebRtc.Rtp

open System
open Rbt.WebRtc

type RtpHeader = {
    Version: byte
    Padding: bool
    Extension: bool
    CsrcCount: byte
    Marker: bool
    PayloadType: PayloadType
    SequenceNumber: uint16
    Timestamp: uint32
    Ssrc: Ssrc
    Csrcs: uint32 array
    ExtensionProfile: uint16 option
    ExtensionData: byte array option
}

type RtpPacket = {
    Header: RtpHeader
    Payload: ReadOnlyMemory<byte>
    RawData: ReadOnlyMemory<byte>
}

module RtpHeader =
    let MinSize = 12

    let parse (data: ReadOnlySpan<byte>) : Result<RtpHeader * int, WebRtcError> =
        if data.Length < MinSize then
            Error (InvalidPacket "RTP packet too short")
        else
            let firstByte = data.[0]
            let version = (firstByte &&& 0xC0uy) >>> 6

            if version <> 2uy then
                Error (InvalidPacket $"Invalid RTP version: {version}")
            else
                let padding = (firstByte &&& 0x20uy) <> 0uy
                let extension = (firstByte &&& 0x10uy) <> 0uy
                let csrcCount = firstByte &&& 0x0Fuy

                let secondByte = data.[1]
                let marker = (secondByte &&& 0x80uy) <> 0uy
                let payloadType = PayloadType.Create(secondByte &&& 0x7Fuy)

                let sequenceNumber =
                    (uint16 data.[2] <<< 8) ||| uint16 data.[3]

                let timestamp =
                    (uint32 data.[4] <<< 24) |||
                    (uint32 data.[5] <<< 16) |||
                    (uint32 data.[6] <<< 8) |||
                    uint32 data.[7]

                let ssrc = Ssrc.FromBytes(data.Slice(8, 4))

                let csrcSize = int csrcCount * 4
                let headerSize = MinSize + csrcSize

                if data.Length < headerSize then
                    Error (InvalidPacket "RTP packet too short for CSRC")
                else
                    let csrcs = Array.zeroCreate<uint32> (int csrcCount)
                    for i in 0 .. int csrcCount - 1 do
                        let offset = MinSize + i * 4
                        csrcs.[i] <-
                            (uint32 data.[offset] <<< 24) |||
                            (uint32 data.[offset + 1] <<< 16) |||
                            (uint32 data.[offset + 2] <<< 8) |||
                            uint32 data.[offset + 3]

                    let mutable totalHeaderSize = headerSize
                    let mutable extProfile = None
                    let mutable extData = None

                    if extension && data.Length >= headerSize + 4 then
                        let profile =
                            (uint16 data.[headerSize] <<< 8) |||
                            uint16 data.[headerSize + 1]
                        let extLength =
                            int ((uint16 data.[headerSize + 2] <<< 8) |||
                                 uint16 data.[headerSize + 3]) * 4

                        if data.Length >= headerSize + 4 + extLength then
                            extProfile <- Some profile
                            extData <- Some (data.Slice(headerSize + 4, extLength).ToArray())
                            totalHeaderSize <- headerSize + 4 + extLength

                    let header = {
                        Version = version
                        Padding = padding
                        Extension = extension
                        CsrcCount = csrcCount
                        Marker = marker
                        PayloadType = payloadType
                        SequenceNumber = sequenceNumber
                        Timestamp = timestamp
                        Ssrc = ssrc
                        Csrcs = csrcs
                        ExtensionProfile = extProfile
                        ExtensionData = extData
                    }

                    Ok (header, totalHeaderSize)

    let serialize (header: RtpHeader) (buffer: Span<byte>) : int =
        let mutable offset = 0

        let firstByte =
            (header.Version <<< 6) |||
            (if header.Padding then 0x20uy else 0uy) |||
            (if header.Extension then 0x10uy else 0uy) |||
            header.CsrcCount
        buffer.[offset] <- firstByte
        offset <- offset + 1

        let secondByte =
            (if header.Marker then 0x80uy else 0uy) |||
            header.PayloadType.Value
        buffer.[offset] <- secondByte
        offset <- offset + 1

        buffer.[offset] <- byte (header.SequenceNumber >>> 8)
        buffer.[offset + 1] <- byte header.SequenceNumber
        offset <- offset + 2

        buffer.[offset] <- byte (header.Timestamp >>> 24)
        buffer.[offset + 1] <- byte (header.Timestamp >>> 16)
        buffer.[offset + 2] <- byte (header.Timestamp >>> 8)
        buffer.[offset + 3] <- byte header.Timestamp
        offset <- offset + 4

        let ssrcVal = header.Ssrc.Value
        buffer.[offset] <- byte (ssrcVal >>> 24)
        buffer.[offset + 1] <- byte (ssrcVal >>> 16)
        buffer.[offset + 2] <- byte (ssrcVal >>> 8)
        buffer.[offset + 3] <- byte ssrcVal
        offset <- offset + 4

        for csrc in header.Csrcs do
            buffer.[offset] <- byte (csrc >>> 24)
            buffer.[offset + 1] <- byte (csrc >>> 16)
            buffer.[offset + 2] <- byte (csrc >>> 8)
            buffer.[offset + 3] <- byte csrc
            offset <- offset + 4

        match header.ExtensionProfile, header.ExtensionData with
        | Some profile, Some extData ->
            buffer.[offset] <- byte (profile >>> 8)
            buffer.[offset + 1] <- byte profile
            let extLen = extData.Length / 4
            buffer.[offset + 2] <- byte (extLen >>> 8)
            buffer.[offset + 3] <- byte extLen
            offset <- offset + 4
            extData.CopyTo(buffer.Slice(offset))
            offset <- offset + extData.Length
        | _ -> ()

        offset

module RtpPacket =
    let parse (data: ReadOnlyMemory<byte>) : Result<RtpPacket, WebRtcError> =
        RtpHeader.parse (data.Span)
        |> Result.map (fun (header, headerSize) ->
            {
                Header = header
                Payload = data.Slice(headerSize)
                RawData = data
            })

    let rewriteSsrc (newSsrc: Ssrc) (packet: RtpPacket) (outputBuffer: Memory<byte>) : int =
        let span = outputBuffer.Span
        packet.RawData.Span.CopyTo(span)

        let ssrcVal = newSsrc.Value
        span.[8] <- byte (ssrcVal >>> 24)
        span.[9] <- byte (ssrcVal >>> 16)
        span.[10] <- byte (ssrcVal >>> 8)
        span.[11] <- byte ssrcVal

        packet.RawData.Length

    /// Overwrite, in place, the value of a one-byte (RFC 5285, profile 0xBEDE)
    /// RTP header extension with the given id. Returns true if found+written.
    /// Used to stamp our own transport-wide sequence number onto a forwarded
    /// packet for TWCC. `value.Length` must match the existing element length.
    let tryOverwriteOneByteExtension (span: System.Span<byte>) (targetId: int) (value: System.ReadOnlySpan<byte>) : bool =
        if span.Length < 12 || (span.[0] &&& 0x10uy) = 0uy then false
        else
            let csrc = int (span.[0] &&& 0x0Fuy)
            let extStart = 12 + csrc * 4
            if extStart + 4 > span.Length then false
            elif not (span.[extStart] = 0xBEuy && span.[extStart + 1] = 0xDEuy) then false
            else
                let extWords = (int span.[extStart + 2] <<< 8) ||| int span.[extStart + 3]
                let dataStart = extStart + 4
                let dataEnd = min span.Length (dataStart + extWords * 4)
                let mutable pos = dataStart
                let mutable wrote = false
                while pos < dataEnd && not wrote do
                    let b = span.[pos]
                    if b = 0uy then pos <- pos + 1
                    else
                        let id = int ((b &&& 0xF0uy) >>> 4)
                        let len = int (b &&& 0x0Fuy) + 1
                        if pos + 1 + len <= dataEnd then
                            if id = targetId && len = value.Length then
                                value.CopyTo(span.Slice(pos + 1, len))
                                wrote <- true
                            pos <- pos + 1 + len
                        else pos <- dataEnd
                wrote

    /// Rewrite SSRC (bytes 8-11), sequence number (2-3) and timestamp (4-7).
    /// Used when forwarding a simulcast layer to a subscriber: the SSRC becomes
    /// the subscription's stable outbound SSRC, and seq/timestamp are remapped to
    /// a continuous outbound series so the layer can be switched without breaking
    /// the decoder.
    let rewriteHeader (newSsrc: Ssrc) (newSeq: uint16) (newTs: uint32) (packet: RtpPacket) (outputBuffer: Memory<byte>) : int =
        let span = outputBuffer.Span
        packet.RawData.Span.CopyTo(span)

        span.[2] <- byte (newSeq >>> 8)
        span.[3] <- byte newSeq

        span.[4] <- byte (newTs >>> 24)
        span.[5] <- byte (newTs >>> 16)
        span.[6] <- byte (newTs >>> 8)
        span.[7] <- byte newTs

        let ssrcVal = newSsrc.Value
        span.[8] <- byte (ssrcVal >>> 24)
        span.[9] <- byte (ssrcVal >>> 16)
        span.[10] <- byte (ssrcVal >>> 8)
        span.[11] <- byte ssrcVal

        packet.RawData.Length

    /// Construct a serialized RtpPacket from header fields and payload bytes.
    let create
        (pt: PayloadType)
        (ssrc: Ssrc)
        (seq: uint16)
        (timestamp: uint32)
        (marker: bool)
        (twccExtId: int option)
        (payload: byte array)
        : RtpPacket =
        let extData =
            twccExtId
            |> Option.map (fun id -> [| byte ((id <<< 4) ||| 0x01); 0uy; 0uy; 0uy |])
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
        let hdrBuf = Array.zeroCreate<byte> 64
        let hdrLen = RtpHeader.serialize header (hdrBuf.AsSpan())
        let raw = Array.zeroCreate<byte> (hdrLen + payload.Length)
        Array.blit hdrBuf 0 raw 0 hdrLen
        Array.blit payload 0 raw hdrLen payload.Length
        {
            Header = header
            Payload = ReadOnlyMemory(raw, hdrLen, payload.Length)
            RawData = ReadOnlyMemory(raw)
        }
