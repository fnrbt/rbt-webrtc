namespace Rbt.WebRtc.Srtp

open System
open Rbt.WebRtc
open Rbt.WebRtc.Rtp

type SrtpPacketInfo = {
    Ssrc: Ssrc
    SequenceNumber: uint16
    PayloadType: byte
    Marker: bool
    Timestamp: uint32
    HeaderLength: int
    PayloadLength: int
}

module SrtpPacket =
    let isSrtpPacket (data: ReadOnlySpan<byte>) =
        data.Length >= 12 &&
        (data.[0] &&& 0xC0uy) = 0x80uy

    let isSrtcpPacket (data: ReadOnlySpan<byte>) =
        data.Length >= 12 &&
        let pt = data.[1]
        pt >= 200uy && pt <= 207uy

    let parseInfo (data: ReadOnlySpan<byte>) : Result<SrtpPacketInfo, WebRtcError> =
        if data.Length < 12 then
            Error (InvalidPacket "SRTP packet too short")
        else
            let version = (data.[0] &&& 0xC0uy) >>> 6
            if version <> 2uy then
                Error (InvalidPacket "Invalid RTP version")
            else
                let padding = (data.[0] &&& 0x20uy) <> 0uy
                let extension = (data.[0] &&& 0x10uy) <> 0uy
                let csrcCount = int (data.[0] &&& 0x0Fuy)

                let marker = (data.[1] &&& 0x80uy) <> 0uy
                let payloadType = data.[1] &&& 0x7Fuy

                let sequenceNumber =
                    (uint16 data.[2] <<< 8) ||| uint16 data.[3]

                let timestamp =
                    (uint32 data.[4] <<< 24) |||
                    (uint32 data.[5] <<< 16) |||
                    (uint32 data.[6] <<< 8) |||
                    uint32 data.[7]

                let ssrc =
                    (uint32 data.[8] <<< 24) |||
                    (uint32 data.[9] <<< 16) |||
                    (uint32 data.[10] <<< 8) |||
                    uint32 data.[11]

                let mutable headerLen = 12 + csrcCount * 4

                if extension && data.Length >= headerLen + 4 then
                    let extLen = int ((uint16 data.[headerLen + 2] <<< 8) ||| uint16 data.[headerLen + 3]) * 4
                    headerLen <- headerLen + 4 + extLen

                let payloadLen = data.Length - headerLen - 10

                Ok {
                    Ssrc = Ssrc.Create ssrc
                    SequenceNumber = sequenceNumber
                    PayloadType = payloadType
                    Marker = marker
                    Timestamp = timestamp
                    HeaderLength = headerLen
                    PayloadLength = payloadLen
                }

    let decrypt (ctx: SrtpContext) (data: Memory<byte>) : Result<RtpPacket, WebRtcError> =
        match parseInfo (data.Span) with
        | Error e -> Error e
        | Ok info ->
            match SrtpContext.decrypt ctx info.Ssrc.Value info.SequenceNumber info.HeaderLength (data.Span) with
            | Error e -> Error e
            | Ok decryptedLen ->
                let decrypted = data.Slice(0, decryptedLen)
                RtpPacket.parse (decrypted.ToArray().AsMemory())

    let encrypt (ctx: SrtpContext) (packet: RtpPacket) (buffer: Memory<byte>) : int =
        packet.RawData.CopyTo(buffer)
        let totalLen = packet.RawData.Length + 10

        let header = packet.Header
        SrtpContext.encrypt ctx header.Ssrc.Value header.SequenceNumber (packet.RawData.Length - packet.Payload.Length) (buffer.Span.Slice(0, totalLen))

    let rewriteAndEncrypt
        (ctx: SrtpContext)
        (packet: RtpPacket)
        (newSsrc: Ssrc)
        (buffer: Memory<byte>)
        : int =

        let written = RtpPacket.rewriteSsrc newSsrc packet buffer
        let totalLen = written + 10

        SrtpContext.encrypt ctx newSsrc.Value packet.Header.SequenceNumber (written - packet.Payload.Length) (buffer.Span.Slice(0, totalLen))

    /// Rewrite SSRC + sequence number + timestamp, then SRTP-encrypt. The SRTP
    /// IV/ROC use the new (outbound) sequence number. Used for simulcast layer
    /// forwarding where seq/ts are remapped to a continuous per-subscriber series.
    /// Rewrite the sdes:mid header extension (id = midId) in place to `value`, so a
    /// forwarded packet demuxes to the subscriber's matching recv m-line rather
    /// than colliding on the publisher's original mid. No-op when None or the
    /// element length differs (single-char mids match; see WebRtcPeer note).
    let private applyMidRewrite (midRewrite: (int * byte[]) option) (span: System.Span<byte>) =
        match midRewrite with
        | Some (midId, midBytes) ->
            RtpPacket.tryOverwriteOneByteExtension span midId (ReadOnlySpan(midBytes)) |> ignore
        | None -> ()

    let rewriteAndEncryptFull
        (ctx: SrtpContext)
        (packet: RtpPacket)
        (newSsrc: Ssrc)
        (newSeq: uint16)
        (newTs: uint32)
        (midRewrite: (int * byte[]) option)
        (buffer: Memory<byte>)
        : int =

        let written = RtpPacket.rewriteHeader newSsrc newSeq newTs packet buffer
        applyMidRewrite midRewrite (buffer.Span.Slice(0, written))
        let totalLen = written + 10

        SrtpContext.encrypt ctx newSsrc.Value newSeq (written - packet.Payload.Length) (buffer.Span.Slice(0, totalLen))

    /// As rewriteAndEncryptFull, but also stamps a transport-wide sequence number
    /// into the packet's transport-cc header extension (id = twccId) before
    /// encrypting, so the receiver returns TWCC feedback for it. Returns
    /// (length, tagged) where tagged indicates the extension was present+written.
    let rewriteAndEncryptTwcc
        (ctx: SrtpContext)
        (packet: RtpPacket)
        (newSsrc: Ssrc)
        (newSeq: uint16)
        (newTs: uint32)
        (twccId: int)
        (twccSeq: uint16)
        (midRewrite: (int * byte[]) option)
        (buffer: Memory<byte>)
        : int * bool =

        let written = RtpPacket.rewriteHeader newSsrc newSeq newTs packet buffer
        applyMidRewrite midRewrite (buffer.Span.Slice(0, written))
        let seqBytes = [| byte (twccSeq >>> 8); byte twccSeq |]
        let tagged =
            RtpPacket.tryOverwriteOneByteExtension (buffer.Span.Slice(0, written)) twccId (ReadOnlySpan(seqBytes))
        let totalLen = written + 10
        let len = SrtpContext.encrypt ctx newSsrc.Value newSeq (written - packet.Payload.Length) (buffer.Span.Slice(0, totalLen))
        len, tagged

module SrtcpPacket =
    let decrypt (ctx: SrtpContext) (data: Memory<byte>) : Result<RtcpPacket list, WebRtcError> =
        if data.Length < 12 + 4 + 10 then
            Error (InvalidPacket "SRTCP packet too short")
        else
            // Verify auth tag and decrypt in place, then parse the plaintext RTCP.
            match SrtpContext.unprotectRtcp ctx (data.Span) with
            | Error e -> Error e
            | Ok rtcpLen ->
                RtcpPacket.parse (data.Slice(0, rtcpLen).ToArray().AsMemory())

    let encrypt (ctx: SrtpContext) (packets: RtcpPacket list) (buffer: Memory<byte>) : int =
        let span = buffer.Span
        let mutable rtcpLen = 0

        for packet in packets do
            match packet with
            | SR sr ->
                rtcpLen <- rtcpLen + RtcpPacket.serializeSenderReport sr (span.Slice(rtcpLen))
            | RR rr ->
                rtcpLen <- rtcpLen + RtcpPacket.serializeReceiverReport rr (span.Slice(rtcpLen))
            | Pli pli ->
                rtcpLen <- rtcpLen + RtcpPacket.serializePli pli (span.Slice(rtcpLen))
            | Fir fir ->
                rtcpLen <- rtcpLen + RtcpPacket.serializeFir fir (span.Slice(rtcpLen))
            | Nack nack ->
                rtcpLen <- rtcpLen + RtcpPacket.serializeNack nack (span.Slice(rtcpLen))
            | Remb remb ->
                rtcpLen <- rtcpLen + RtcpPacket.serializeRemb remb (span.Slice(rtcpLen))
            | Twcc fb ->
                rtcpLen <- rtcpLen + RtcpPacket.serializeTwcc (Ssrc.Create 0u) (Ssrc.Create 0u) fb (span.Slice(rtcpLen))
            | RtcpPacket.Unknown _ -> ()

        if rtcpLen = 0 then
            0
        else
            // Encrypt body + append SRTCP index + real HMAC-SHA1-80 auth tag.
            SrtpContext.protectRtcp ctx span rtcpLen
