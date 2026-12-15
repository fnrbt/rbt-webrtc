namespace Rbt.WebRtc.Rtp

open System
open Rbt.WebRtc

type RtcpPacketType =
    | SenderReport = 200uy
    | ReceiverReport = 201uy
    | SourceDescription = 202uy
    | Goodbye = 203uy
    | ApplicationDefined = 204uy
    | TransportFeedback = 205uy
    | PayloadFeedback = 206uy
    | ExtendedReport = 207uy

type RtcpHeader = {
    Version: byte
    Padding: bool
    ReceptionReportCount: byte
    PacketType: RtcpPacketType
    Length: uint16
}

type ReceptionReport = {
    Ssrc: Ssrc
    FractionLost: byte
    CumulativeLost: int
    ExtHighestSeq: uint32
    Jitter: uint32
    LastSr: uint32
    DelaySinceLastSr: uint32
}

type SenderInfo = {
    NtpTimestampMsw: uint32
    NtpTimestampLsw: uint32
    RtpTimestamp: uint32
    SenderPacketCount: uint32
    SenderOctetCount: uint32
}

type SenderReportPacket = {
    Ssrc: Ssrc
    SenderInfo: SenderInfo
    ReceptionReports: ReceptionReport list
}

type ReceiverReportPacket = {
    Ssrc: Ssrc
    ReceptionReports: ReceptionReport list
}

type RtcpFeedbackMessageType =
    | Nack = 1uy
    | Pli = 1uy
    | Fir = 4uy
    | Remb = 15uy

type NackItem = {
    PacketId: uint16
    BlpMask: uint16
}

type NackPacket = {
    SenderSsrc: Ssrc
    MediaSsrc: Ssrc
    Items: NackItem list
}

type PliPacket = {
    SenderSsrc: Ssrc
    MediaSsrc: Ssrc
}

type FirItem = {
    Ssrc: Ssrc
    SeqNr: byte
}

type FirPacket = {
    SenderSsrc: Ssrc
    Items: FirItem list
}

type RembPacket = {
    SenderSsrc: Ssrc
    Bitrate: uint64
    Ssrcs: Ssrc list
}

type RtcpPacket =
    | SR of SenderReportPacket
    | RR of ReceiverReportPacket
    | Nack of NackPacket
    | Pli of PliPacket
    | Fir of FirPacket
    | Remb of RembPacket
    | Twcc of TwccFeedback
    | Unknown of byte array

module RtcpHeader =
    let Size = 4

    let parse (data: ReadOnlySpan<byte>) : Result<RtcpHeader, WebRtcError> =
        if data.Length < Size then
            Error (InvalidPacket "RTCP packet too short")
        else
            let firstByte = data.[0]
            let version = (firstByte &&& 0xC0uy) >>> 6

            if version <> 2uy then
                Error (InvalidPacket $"Invalid RTCP version: {version}")
            else
                let padding = (firstByte &&& 0x20uy) <> 0uy
                let rc = firstByte &&& 0x1Fuy
                let pt = data.[1]
                let length = (uint16 data.[2] <<< 8) ||| uint16 data.[3]

                Ok {
                    Version = version
                    Padding = padding
                    ReceptionReportCount = rc
                    PacketType = LanguagePrimitives.EnumOfValue pt
                    Length = length
                }

module RtcpPacket =
    let parseReceptionReport (data: ReadOnlySpan<byte>) : ReceptionReport =
        {
            Ssrc = Ssrc.FromBytes(data.Slice(0, 4))
            FractionLost = data.[4]
            CumulativeLost =
                let raw =
                    (int data.[5] <<< 16) |||
                    (int data.[6] <<< 8) |||
                    int data.[7]
                if raw &&& 0x800000 <> 0 then raw - 0x1000000 else raw
            ExtHighestSeq =
                (uint32 data.[8] <<< 24) |||
                (uint32 data.[9] <<< 16) |||
                (uint32 data.[10] <<< 8) |||
                uint32 data.[11]
            Jitter =
                (uint32 data.[12] <<< 24) |||
                (uint32 data.[13] <<< 16) |||
                (uint32 data.[14] <<< 8) |||
                uint32 data.[15]
            LastSr =
                (uint32 data.[16] <<< 24) |||
                (uint32 data.[17] <<< 16) |||
                (uint32 data.[18] <<< 8) |||
                uint32 data.[19]
            DelaySinceLastSr =
                (uint32 data.[20] <<< 24) |||
                (uint32 data.[21] <<< 16) |||
                (uint32 data.[22] <<< 8) |||
                uint32 data.[23]
        }

    let parseSenderReport (data: ReadOnlySpan<byte>) (header: RtcpHeader) : Result<SenderReportPacket, WebRtcError> =
        if data.Length < 24 then
            Error (InvalidPacket "SR packet too short")
        else
            let ssrc = Ssrc.FromBytes(data.Slice(0, 4))
            let senderInfo = {
                NtpTimestampMsw =
                    (uint32 data.[4] <<< 24) |||
                    (uint32 data.[5] <<< 16) |||
                    (uint32 data.[6] <<< 8) |||
                    uint32 data.[7]
                NtpTimestampLsw =
                    (uint32 data.[8] <<< 24) |||
                    (uint32 data.[9] <<< 16) |||
                    (uint32 data.[10] <<< 8) |||
                    uint32 data.[11]
                RtpTimestamp =
                    (uint32 data.[12] <<< 24) |||
                    (uint32 data.[13] <<< 16) |||
                    (uint32 data.[14] <<< 8) |||
                    uint32 data.[15]
                SenderPacketCount =
                    (uint32 data.[16] <<< 24) |||
                    (uint32 data.[17] <<< 16) |||
                    (uint32 data.[18] <<< 8) |||
                    uint32 data.[19]
                SenderOctetCount =
                    (uint32 data.[20] <<< 24) |||
                    (uint32 data.[21] <<< 16) |||
                    (uint32 data.[22] <<< 8) |||
                    uint32 data.[23]
            }

            let mutable reports: ReceptionReport list = []
            for i in int header.ReceptionReportCount - 1 .. -1 .. 0 do
                let offset = 24 + i * 24
                if data.Length >= offset + 24 then
                    reports <- parseReceptionReport (data.Slice(offset, 24)) :: reports

            Ok { Ssrc = ssrc; SenderInfo = senderInfo; ReceptionReports = reports }

    let parseReceiverReport (data: ReadOnlySpan<byte>) (header: RtcpHeader) : Result<ReceiverReportPacket, WebRtcError> =
        if data.Length < 4 then
            Error (InvalidPacket "RR packet too short")
        else
            let ssrc = Ssrc.FromBytes(data.Slice(0, 4))
            let mutable reports: ReceptionReport list = []
            for i in int header.ReceptionReportCount - 1 .. -1 .. 0 do
                let offset = 4 + i * 24
                if data.Length >= offset + 24 then
                    reports <- parseReceptionReport (data.Slice(offset, 24)) :: reports

            Ok { Ssrc = ssrc; ReceptionReports = reports }

    let parseNack (data: ReadOnlySpan<byte>) : Result<NackPacket, WebRtcError> =
        if data.Length < 8 then
            Error (InvalidPacket "NACK packet too short")
        else
            let senderSsrc = Ssrc.FromBytes(data.Slice(0, 4))
            let mediaSsrc = Ssrc.FromBytes(data.Slice(4, 4))

            let itemCount = (data.Length - 8) / 4
            let mutable items: NackItem list = []
            for i in itemCount - 1 .. -1 .. 0 do
                let offset = 8 + i * 4
                let item = {
                    PacketId = (uint16 data.[offset] <<< 8) ||| uint16 data.[offset + 1]
                    BlpMask = (uint16 data.[offset + 2] <<< 8) ||| uint16 data.[offset + 3]
                }
                items <- item :: items

            Ok { SenderSsrc = senderSsrc; MediaSsrc = mediaSsrc; Items = items }

    let parsePli (data: ReadOnlySpan<byte>) : Result<PliPacket, WebRtcError> =
        if data.Length < 8 then
            Error (InvalidPacket "PLI packet too short")
        else
            Ok {
                SenderSsrc = Ssrc.FromBytes(data.Slice(0, 4))
                MediaSsrc = Ssrc.FromBytes(data.Slice(4, 4))
            }

    let parseFir (data: ReadOnlySpan<byte>) : Result<FirPacket, WebRtcError> =
        if data.Length < 16 then
            Error (InvalidPacket "FIR packet too short")
        else
            let senderSsrc = Ssrc.FromBytes(data.Slice(0, 4))
            let itemCount = (data.Length - 8) / 8
            let mutable items : FirItem list = []
            for i in itemCount - 1 .. -1 .. 0 do
                let offset = 8 + i * 8
                items <- { Ssrc = Ssrc.FromBytes(data.Slice(offset, 4)); SeqNr = data.[offset + 4] } :: items
            Ok { SenderSsrc = senderSsrc; Items = items }

    let parseRemb (data: ReadOnlySpan<byte>) : Result<RembPacket, WebRtcError> =
        // `data` is the FCI (payload after the 4-byte RTCP header):
        // senderSSRC(4), mediaSSRC(4, unused/0), "REMB"(4), numSSRC(1),
        // exp(6b)+mantissa-hi(2b), mantissa(16b), then numSSRC × SSRC(4).
        if data.Length < 16 then
            Error (InvalidPacket "REMB packet too short")
        else
            let senderSsrc = Ssrc.FromBytes(data.Slice(0, 4))
            let numSsrcs = int data.[12]
            let brExp = (data.[13] &&& 0xFCuy) >>> 2
            let brMantissa =
                (uint64 (data.[13] &&& 0x03uy) <<< 16) |||
                (uint64 data.[14] <<< 8) |||
                uint64 data.[15]
            let bitrate = brMantissa <<< int brExp

            let mutable ssrcs: Ssrc list = []
            for i in numSsrcs - 1 .. -1 .. 0 do
                let offset = 16 + i * 4
                if data.Length >= offset + 4 then
                    ssrcs <- Ssrc.FromBytes(data.Slice(offset, 4)) :: ssrcs

            Ok { SenderSsrc = senderSsrc; Bitrate = bitrate; Ssrcs = ssrcs }

    let parse (data: ReadOnlyMemory<byte>) : Result<RtcpPacket list, WebRtcError> =
        let rec parsePackets (offset: int) (acc: RtcpPacket list) =
            if offset >= data.Length then
                Ok (List.rev acc)
            else
                let span = data.Span.Slice(offset)
                match RtcpHeader.parse span with
                | Error e -> Error e
                | Ok header ->
                    let packetLen = (int header.Length + 1) * 4
                    if offset + packetLen > data.Length then
                        Error (InvalidPacket "RTCP packet length exceeds buffer")
                    else
                        let payloadLen =
                            if header.Padding && packetLen > 4 then
                                let padLen = int span.[packetLen - 1]
                                if padLen > 0 && padLen <= packetLen - 4 then packetLen - 4 - padLen
                                else packetLen - 4
                            else
                                packetLen - 4
                        let payload = span.Slice(4, payloadLen)
                        let packet =
                            match header.PacketType with
                            | RtcpPacketType.SenderReport ->
                                parseSenderReport payload header |> Result.map SR
                            | RtcpPacketType.ReceiverReport ->
                                parseReceiverReport payload header |> Result.map RR
                            | RtcpPacketType.TransportFeedback when header.ReceptionReportCount = 1uy ->
                                parseNack payload |> Result.map Nack
                            | RtcpPacketType.TransportFeedback when header.ReceptionReportCount = 15uy ->
                                match Twcc.parse payload with
                                | Ok fb -> Ok (Twcc fb)
                                | Error _ -> Ok (Unknown (span.Slice(0, packetLen).ToArray()))
                            | RtcpPacketType.PayloadFeedback when header.ReceptionReportCount = 1uy ->
                                parsePli payload |> Result.map Pli
                            | RtcpPacketType.PayloadFeedback when header.ReceptionReportCount = 4uy ->
                                parseFir payload |> Result.map Fir
                            | RtcpPacketType.PayloadFeedback when header.ReceptionReportCount = 15uy ->
                                parseRemb payload |> Result.map Remb
                            | _ ->
                                Ok (Unknown (span.Slice(0, packetLen).ToArray()))

                        match packet with
                        | Error e -> Error e
                        | Ok p -> parsePackets (offset + packetLen) (p :: acc)

        parsePackets 0 []

    /// Serialize a 24-byte RFC 3550 reception report block.
    let serializeReceptionReport (rr: ReceptionReport) (buffer: Span<byte>) : int =
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(buffer.Slice(0), rr.Ssrc.Value)
        buffer.[4] <- rr.FractionLost
        let clampedLost = max -8388608 (min 8388607 rr.CumulativeLost)
        let lost24 = clampedLost &&& 0xFFFFFF
        buffer.[5] <- byte (lost24 >>> 16)
        buffer.[6] <- byte (lost24 >>> 8)
        buffer.[7] <- byte lost24
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(buffer.Slice(8), rr.ExtHighestSeq)
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(buffer.Slice(12), rr.Jitter)
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(buffer.Slice(16), rr.LastSr)
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(buffer.Slice(20), rr.DelaySinceLastSr)
        24

    /// Serialize a Sender Report (PT=200, RFC 3550 §6.4.1), including any
    /// reception reports (up to 31). Returns the byte length written.
    let serializeSenderReport (sr: SenderReportPacket) (buffer: Span<byte>) : int =
        let reports = sr.ReceptionReports |> List.truncate 31
        let rc = reports.Length
        let lengthField = 6 + 6 * rc                        // words - 1
        buffer.[0] <- (2uy <<< 6) ||| byte rc               // V=2, P=0, RC
        buffer.[1] <- byte RtcpPacketType.SenderReport      // 200
        buffer.[2] <- byte (lengthField >>> 8)
        buffer.[3] <- byte lengthField
        let si = sr.SenderInfo
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(buffer.Slice(4), sr.Ssrc.Value)
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(buffer.Slice(8), si.NtpTimestampMsw)
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(buffer.Slice(12), si.NtpTimestampLsw)
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(buffer.Slice(16), si.RtpTimestamp)
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(buffer.Slice(20), si.SenderPacketCount)
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(buffer.Slice(24), si.SenderOctetCount)
        let mutable offset = 28
        for r in reports do
            offset <- offset + serializeReceptionReport r (buffer.Slice(offset))
        offset

    /// Serialize a Receiver Report (PT=201, RFC 3550 §6.4.2). Returns the byte length written.
    let serializeReceiverReport (rr: ReceiverReportPacket) (buffer: Span<byte>) : int =
        let reports = rr.ReceptionReports |> List.truncate 31
        let rc = reports.Length
        let lengthField = 1 + 6 * rc
        buffer.[0] <- (2uy <<< 6) ||| byte rc
        buffer.[1] <- byte RtcpPacketType.ReceiverReport
        buffer.[2] <- byte (lengthField >>> 8)
        buffer.[3] <- byte lengthField
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(buffer.Slice(4), rr.Ssrc.Value)
        let mutable offset = 8
        for r in reports do
            offset <- offset + serializeReceptionReport r (buffer.Slice(offset))
        offset

    /// Serialize a Full Intra Request (FIR, PT=206, FMT=4, RFC 5104 §4.3.1).
    let serializeFir (fir: FirPacket) (buffer: Span<byte>) : int =
        let itemCount = fir.Items.Length
        let lengthField = 2 + 2 * itemCount
        buffer.[0] <- 0x84uy // V=2, P=0, FMT=4
        buffer.[1] <- byte RtcpPacketType.PayloadFeedback
        buffer.[2] <- byte (lengthField >>> 8)
        buffer.[3] <- byte lengthField
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(buffer.Slice(4), fir.SenderSsrc.Value)
        System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(buffer.Slice(8), 0u)
        let mutable offset = 12
        for item in fir.Items do
            System.Buffers.Binary.BinaryPrimitives.WriteUInt32BigEndian(buffer.Slice(offset), item.Ssrc.Value)
            buffer.[offset + 4] <- item.SeqNr
            buffer.[offset + 5] <- 0uy
            buffer.[offset + 6] <- 0uy
            buffer.[offset + 7] <- 0uy
            offset <- offset + 8
        offset

    /// Serialize an RTCP TWCC feedback packet (PT=205, FMT=15).
    let serializeTwcc (senderSsrc: Ssrc) (mediaSsrc: Ssrc) (fb: TwccFeedback) (buffer: Span<byte>) : int =
        Twcc.serialize senderSsrc mediaSsrc fb buffer

    let serializePli (pli: PliPacket) (buffer: Span<byte>) : int =
        buffer.[0] <- 0x81uy
        buffer.[1] <- byte RtcpPacketType.PayloadFeedback
        buffer.[2] <- 0uy
        buffer.[3] <- 2uy

        let senderVal = pli.SenderSsrc.Value
        buffer.[4] <- byte (senderVal >>> 24)
        buffer.[5] <- byte (senderVal >>> 16)
        buffer.[6] <- byte (senderVal >>> 8)
        buffer.[7] <- byte senderVal

        let mediaVal = pli.MediaSsrc.Value
        buffer.[8] <- byte (mediaVal >>> 24)
        buffer.[9] <- byte (mediaVal >>> 16)
        buffer.[10] <- byte (mediaVal >>> 8)
        buffer.[11] <- byte mediaVal

        12

    let serializeNack (nack: NackPacket) (buffer: Span<byte>) : int =
        let itemCount = nack.Items.Length
        let length = 2 + itemCount

        buffer.[0] <- 0x81uy
        buffer.[1] <- byte RtcpPacketType.TransportFeedback
        buffer.[2] <- byte (length >>> 8)
        buffer.[3] <- byte length

        let senderVal = nack.SenderSsrc.Value
        buffer.[4] <- byte (senderVal >>> 24)
        buffer.[5] <- byte (senderVal >>> 16)
        buffer.[6] <- byte (senderVal >>> 8)
        buffer.[7] <- byte senderVal

        let mediaVal = nack.MediaSsrc.Value
        buffer.[8] <- byte (mediaVal >>> 24)
        buffer.[9] <- byte (mediaVal >>> 16)
        buffer.[10] <- byte (mediaVal >>> 8)
        buffer.[11] <- byte mediaVal

        let mutable offset = 12
        for item in nack.Items do
            buffer.[offset] <- byte (item.PacketId >>> 8)
            buffer.[offset + 1] <- byte item.PacketId
            buffer.[offset + 2] <- byte (item.BlpMask >>> 8)
            buffer.[offset + 3] <- byte item.BlpMask
            offset <- offset + 4

        offset

    /// Serialize an REMB (Receiver Estimated Max Bitrate) packet — a PSFB
    /// (PT=206) with FMT=15 and the "REMB" FCI, per
    /// draft-alvestrand-rmcat-remb. The bitrate is encoded as an 18-bit
    /// mantissa scaled by a 6-bit exponent.
    let serializeRemb (remb: RembPacket) (buffer: Span<byte>) : int =
        let numSsrcs = List.length remb.Ssrcs
        // Words = header(1) + senderSsrc(1) + mediaSsrc(1) + "REMB"+num+br(2) + ssrcs.
        let lengthField = 4 + numSsrcs

        buffer.[0] <- 0x8Fuy   // V=2, P=0, FMT=15
        buffer.[1] <- byte RtcpPacketType.PayloadFeedback   // 206
        buffer.[2] <- byte (lengthField >>> 8)
        buffer.[3] <- byte lengthField

        let senderVal = remb.SenderSsrc.Value
        buffer.[4] <- byte (senderVal >>> 24)
        buffer.[5] <- byte (senderVal >>> 16)
        buffer.[6] <- byte (senderVal >>> 8)
        buffer.[7] <- byte senderVal

        // Media SSRC field is always 0 for REMB (the SSRCs it applies to are
        // in the feedback list below).
        buffer.[8] <- 0uy
        buffer.[9] <- 0uy
        buffer.[10] <- 0uy
        buffer.[11] <- 0uy

        // "REMB" identifier.
        buffer.[12] <- 0x52uy
        buffer.[13] <- 0x45uy
        buffer.[14] <- 0x4Duy
        buffer.[15] <- 0x42uy

        buffer.[16] <- byte numSsrcs

        // Encode bitrate as 6-bit exp + 18-bit mantissa.
        let mutable mantissa = remb.Bitrate
        let mutable exp = 0
        while mantissa > 0x3FFFFUL do
            mantissa <- mantissa >>> 1
            exp <- exp + 1
        buffer.[17] <- byte ((exp <<< 2) ||| int ((mantissa >>> 16) &&& 0x3UL))
        buffer.[18] <- byte ((mantissa >>> 8) &&& 0xFFUL)
        buffer.[19] <- byte (mantissa &&& 0xFFUL)

        let mutable offset = 20
        for ssrc in remb.Ssrcs do
            let v = ssrc.Value
            buffer.[offset] <- byte (v >>> 24)
            buffer.[offset + 1] <- byte (v >>> 16)
            buffer.[offset + 2] <- byte (v >>> 8)
            buffer.[offset + 3] <- byte v
            offset <- offset + 4

        offset
