namespace Rbt.WebRtc.Sctp

open System
open System.Collections.Concurrent
open System.Collections.Generic
open System.Threading

/// SCTP chunk types (RFC 4960, RFC 3758, RFC 6525)
module ChunkType =
    [<Literal>]
    let DATA = 0uy
    [<Literal>]
    let INIT = 1uy
    [<Literal>]
    let INIT_ACK = 2uy
    [<Literal>]
    let SACK = 3uy
    [<Literal>]
    let HEARTBEAT = 4uy
    [<Literal>]
    let HEARTBEAT_ACK = 5uy
    [<Literal>]
    let COOKIE_ECHO = 10uy
    [<Literal>]
    let COOKIE_ACK = 11uy
    [<Literal>]
    let RE_CONFIG = 130uy
    [<Literal>]
    let FORWARD_TSN = 0xC0uy

/// DCEP message types (RFC 8832)
module DcepType =
    [<Literal>]
    let DATA_CHANNEL_ACK = 0x02uy
    [<Literal>]
    let DATA_CHANNEL_OPEN = 0x03uy

/// Payload Protocol Identifiers for DataChannel
module PayloadProtocol =
    [<Literal>]
    let DCEP = 50u
    [<Literal>]
    let STRING = 51u
    [<Literal>]
    let BINARY = 53u
    [<Literal>]
    let STRING_EMPTY = 56u
    [<Literal>]
    let BINARY_EMPTY = 57u

/// RFC 6525 RE-CONFIG parameter types
module ReConfigParamType =
    [<Literal>]
    let OUTGOING_SSN_RESET_REQUEST = 13us
    [<Literal>]
    let INCOMING_SSN_RESET_REQUEST = 14us
    [<Literal>]
    let RE_CONFIG_RESPONSE = 16us

/// RFC 6525 RE-CONFIG response result codes
module ReConfigResult =
    [<Literal>]
    let SUCCESS_NOTHING_TO_DO = 0u
    [<Literal>]
    let SUCCESS_PERFORMED = 1u
    [<Literal>]
    let DENIED = 2u
    [<Literal>]
    let ERROR_WRONG_SSN = 3u
    [<Literal>]
    let ERROR_REQUEST_IN_PROGRESS = 4u
    [<Literal>]
    let ERROR_BAD_SEQ_NO = 5u
    [<Literal>]
    let IN_PROGRESS = 6u

type ReConfigParam =
    | OutgoingSsnResetRequest of reqSeq: uint32 * respSeq: uint32 * senderLastAssignedTsn: uint32 * streams: uint16 list
    | IncomingSsnResetRequest of reqSeq: uint32 * streams: uint16 list
    | ReConfigResponse of respSeq: uint32 * result: uint32
    | UnknownReConfigParam of paramType: uint16 * data: byte array

type SctpChunk =
    | Init of initiateTag: uint32 * aRwnd: uint32 * numOutbound: uint16 * numInbound: uint16 * initialTsn: uint32
    | InitAck of initiateTag: uint32 * aRwnd: uint32 * numOutbound: uint16 * numInbound: uint16 * initialTsn: uint32 * cookie: byte array
    | CookieEcho of cookie: byte array
    | CookieAck
    | Data of tsn: uint32 * streamId: uint16 * streamSeq: uint16 * ppid: uint32 * data: byte array * unordered: bool * beginFlag: bool * endFlag: bool
    | Sack of cumulativeTsn: uint32 * aRwnd: uint32 * gapBlocks: (uint16 * uint16) list * dupTsns: uint32 list
    | Heartbeat of info: byte array
    | HeartbeatAck of info: byte array
    | ForwardTsn of newCumulativeTsn: uint32 * streams: (uint16 * uint16) list
    | ReConfig of parameters: ReConfigParam list
    | UnknownChunk of chunkType: byte * data: byte array

type SctpPacket = {
    SrcPort: uint16
    DstPort: uint16
    VerificationTag: uint32
    Chunks: SctpChunk list
}

module SctpPacket =
    /// Compute CRC32c checksum for SCTP (Castagnoli polynomial)
    let private crc32cTable =
        [| for i in 0u .. 255u do
            let mutable crc = i
            for _ in 0 .. 7 do
                if crc &&& 1u <> 0u then
                    crc <- (crc >>> 1) ^^^ 0x82F63B78u
                else
                    crc <- crc >>> 1
            yield crc |]

    let private computeCrc32c (data: Span<byte>) : uint32 =
        let mutable crc = 0xFFFFFFFFu
        for b in data do
            crc <- crc32cTable.[int ((crc ^^^ uint32 b) &&& 0xFFu)] ^^^ (crc >>> 8)
        crc ^^^ 0xFFFFFFFFu

    let private readU16BE (data: ReadOnlySpan<byte>) (offset: int) =
        (uint16 data.[offset] <<< 8) ||| uint16 data.[offset + 1]

    let private readU32BE (data: ReadOnlySpan<byte>) (offset: int) =
        (uint32 data.[offset] <<< 24) ||| (uint32 data.[offset + 1] <<< 16) |||
        (uint32 data.[offset + 2] <<< 8) ||| uint32 data.[offset + 3]

    let private writeU16BE (buf: Span<byte>) (offset: int) (v: uint16) =
        buf.[offset] <- byte (v >>> 8)
        buf.[offset + 1] <- byte v

    let private writeU32BE (buf: Span<byte>) (offset: int) (v: uint32) =
        buf.[offset] <- byte (v >>> 24)
        buf.[offset + 1] <- byte (v >>> 16)
        buf.[offset + 2] <- byte (v >>> 8)
        buf.[offset + 3] <- byte v

    let private readU16ArrBE (data: byte array) (offset: int) =
        (uint16 data.[offset] <<< 8) ||| uint16 data.[offset + 1]

    let private parseReConfigParams (value: ReadOnlySpan<byte>) : ReConfigParam list =
        let arr = value.ToArray()
        let mutable off = 0
        let mutable result = []
        while off + 4 <= arr.Length do
            let pType = readU16ArrBE arr off
            let pLen = int (readU16ArrBE arr (off + 2))
            if pLen < 4 || off + pLen > arr.Length then
                off <- arr.Length
            else
                let padded = (pLen + 3) &&& ~~~3
                let param =
                    match pType with
                    | ReConfigParamType.OUTGOING_SSN_RESET_REQUEST when pLen >= 16 ->
                        let reqSeq = readU32BE (ReadOnlySpan(arr, off + 4, 4)) 0
                        let respSeq = readU32BE (ReadOnlySpan(arr, off + 8, 4)) 0
                        let lastTsn = readU32BE (ReadOnlySpan(arr, off + 12, 4)) 0
                        let streamCount = (pLen - 16) / 2
                        let streams =
                            [ for i in 0 .. streamCount - 1 -> readU16ArrBE arr (off + 16 + i * 2) ]
                        OutgoingSsnResetRequest(reqSeq, respSeq, lastTsn, streams)
                    | ReConfigParamType.INCOMING_SSN_RESET_REQUEST when pLen >= 8 ->
                        let reqSeq = readU32BE (ReadOnlySpan(arr, off + 4, 4)) 0
                        let streamCount = (pLen - 8) / 2
                        let streams =
                            [ for i in 0 .. streamCount - 1 -> readU16ArrBE arr (off + 8 + i * 2) ]
                        IncomingSsnResetRequest(reqSeq, streams)
                    | ReConfigParamType.RE_CONFIG_RESPONSE when pLen >= 12 ->
                        let respSeq = readU32BE (ReadOnlySpan(arr, off + 4, 4)) 0
                        let res = readU32BE (ReadOnlySpan(arr, off + 8, 4)) 0
                        ReConfigResponse(respSeq, res)
                    | _ ->
                        UnknownReConfigParam(pType, arr.[off + 4 .. off + pLen - 1])
                result <- param :: result
                off <- off + padded
        List.rev result

    let private parseChunk (data: ReadOnlySpan<byte>) : (SctpChunk * int) option =
        if data.Length < 4 then None
        else
            let chunkType = data.[0]
            let flags = data.[1]
            let chunkLen = int (readU16BE data 2)
            if chunkLen < 4 || data.Length < chunkLen then None
            else
                let paddedLen = (chunkLen + 3) &&& ~~~3
                let value = data.Slice(4, chunkLen - 4)
                let chunk =
                    match chunkType with
                    | ChunkType.INIT when value.Length >= 16 ->
                        Init(readU32BE value 0, readU32BE value 4,
                             readU16BE value 8, readU16BE value 10,
                             readU32BE value 12)
                    | ChunkType.INIT_ACK when value.Length >= 16 ->
                        // Extract cookie from optional parameters
                        let cookie =
                            let mutable off = 16
                            let mutable found: byte array = [||]
                            while off + 4 <= value.Length && found.Length = 0 do
                                let paramType = readU16BE value off
                                let paramLen = int (readU16BE value (off + 2))
                                if paramLen < 4 then
                                    off <- value.Length
                                else
                                    if paramType = 7us && paramLen > 4 && off + paramLen <= value.Length then
                                        found <- value.Slice(off + 4, paramLen - 4).ToArray()
                                    off <- off + ((paramLen + 3) &&& ~~~3)
                            found
                        InitAck(readU32BE value 0, readU32BE value 4,
                                readU16BE value 8, readU16BE value 10,
                                readU32BE value 12, cookie)
                    | ChunkType.COOKIE_ECHO ->
                        CookieEcho(value.ToArray())
                    | ChunkType.COOKIE_ACK ->
                        CookieAck
                    | ChunkType.DATA when value.Length >= 12 ->
                        let tsn = readU32BE value 0
                        let streamId = readU16BE value 4
                        let streamSeq = readU16BE value 6
                        let ppid = readU32BE value 8
                        let userData = value.Slice(12).ToArray()
                        let unordered = (flags &&& 0x04uy) <> 0uy
                        let beginF = (flags &&& 0x02uy) <> 0uy
                        let endF = (flags &&& 0x01uy) <> 0uy
                        Data(tsn, streamId, streamSeq, ppid, userData, unordered, beginF, endF)
                    | ChunkType.SACK when value.Length >= 12 ->
                        let cumTsn = readU32BE value 0
                        let aRwnd = readU32BE value 4
                        let numGap = int (readU16BE value 8)
                        let numDup = int (readU16BE value 10)
                        let valueArr = value.ToArray()
                        let valRO = ReadOnlySpan(valueArr)
                        let mutable gaps = []
                        for i in numGap - 1 .. -1 .. 0 do
                            let off = 12 + i * 4
                            if off + 4 <= valueArr.Length then
                                gaps <- (readU16BE valRO off, readU16BE valRO (off + 2)) :: gaps
                        let dupOff = 12 + numGap * 4
                        let mutable dups = []
                        for i in numDup - 1 .. -1 .. 0 do
                            let off = dupOff + i * 4
                            if off + 4 <= valueArr.Length then
                                dups <- (readU32BE valRO off) :: dups
                        Sack(cumTsn, aRwnd, gaps, dups)
                    | ChunkType.HEARTBEAT ->
                        Heartbeat(value.ToArray())
                    | ChunkType.HEARTBEAT_ACK ->
                        HeartbeatAck(value.ToArray())
                    | ChunkType.FORWARD_TSN when value.Length >= 4 ->
                        let newCumTsn = readU32BE value 0
                        let arr = value.ToArray()
                        let streams = ResizeArray<uint16 * uint16>()
                        let mutable off = 4
                        while off + 4 <= arr.Length do
                            streams.Add(readU16ArrBE arr off, readU16ArrBE arr (off + 2))
                            off <- off + 4
                        ForwardTsn(newCumTsn, Seq.toList streams)
                    | ChunkType.RE_CONFIG ->
                        ReConfig(parseReConfigParams value)
                    | _ ->
                        UnknownChunk(chunkType, value.ToArray())
                Some (chunk, min paddedLen data.Length)

    let parse (data: ReadOnlySpan<byte>) : SctpPacket option =
        if data.Length < 12 then None
        else
            let srcPort = readU16BE data 0
            let dstPort = readU16BE data 2
            let vtag = readU32BE data 4
            // data.[8..11] is checksum — skip verification for now

            let mutable offset = 12
            let mutable chunks = []
            while offset < data.Length do
                match parseChunk (data.Slice(offset)) with
                | Some (chunk, consumed) ->
                    chunks <- chunk :: chunks
                    offset <- offset + consumed
                | None ->
                    offset <- data.Length  // stop parsing

            Some {
                SrcPort = srcPort
                DstPort = dstPort
                VerificationTag = vtag
                Chunks = List.rev chunks
            }

    let private serializeReConfigParam (param: ReConfigParam) (buf: Span<byte>) : int =
        match param with
        | OutgoingSsnResetRequest(reqSeq, respSeq, lastTsn, streams) ->
            let paramLen = 16 + streams.Length * 2
            writeU16BE buf 0 ReConfigParamType.OUTGOING_SSN_RESET_REQUEST
            writeU16BE buf 2 (uint16 paramLen)
            writeU32BE buf 4 reqSeq
            writeU32BE buf 8 respSeq
            writeU32BE buf 12 lastTsn
            let mutable off = 16
            for sid in streams do
                writeU16BE buf off sid
                off <- off + 2
            let padded = (paramLen + 3) &&& ~~~3
            for i in paramLen .. padded - 1 do buf.[i] <- 0uy
            padded
        | IncomingSsnResetRequest(reqSeq, streams) ->
            let paramLen = 8 + streams.Length * 2
            writeU16BE buf 0 ReConfigParamType.INCOMING_SSN_RESET_REQUEST
            writeU16BE buf 2 (uint16 paramLen)
            writeU32BE buf 4 reqSeq
            let mutable off = 8
            for sid in streams do
                writeU16BE buf off sid
                off <- off + 2
            let padded = (paramLen + 3) &&& ~~~3
            for i in paramLen .. padded - 1 do buf.[i] <- 0uy
            padded
        | ReConfigResponse(respSeq, res) ->
            writeU16BE buf 0 ReConfigParamType.RE_CONFIG_RESPONSE
            writeU16BE buf 2 12us
            writeU32BE buf 4 respSeq
            writeU32BE buf 8 res
            12
        | UnknownReConfigParam(pType, data) ->
            let paramLen = 4 + data.Length
            writeU16BE buf 0 pType
            writeU16BE buf 2 (uint16 paramLen)
            data.CopyTo(buf.Slice(4))
            let padded = (paramLen + 3) &&& ~~~3
            for i in paramLen .. padded - 1 do buf.[i] <- 0uy
            padded

    let private serializeChunk (chunk: SctpChunk) (buf: Span<byte>) : int =
        match chunk with
        | Init(tag, rwnd, numOut, numIn, tsn) ->
            buf.[0] <- ChunkType.INIT
            buf.[1] <- 0uy
            // Include FORWARD_TSN_SUPPORTED (0xC000) and Supported Extensions (0x8008)
            let valueLen = 16 + 4 + 8
            writeU16BE buf 2 (uint16 (4 + valueLen))
            writeU32BE buf 4 tag
            writeU32BE buf 8 rwnd
            writeU16BE buf 12 numOut
            writeU16BE buf 14 numIn
            writeU32BE buf 16 tsn
            // FORWARD_TSN_SUPPORTED parameter (type=0xC000, length=4)
            writeU16BE buf 20 0xC000us
            writeU16BE buf 22 4us
            // Supported Extensions parameter (type=0x8008, length=6 -> padded 8)
            writeU16BE buf 24 0x8008us
            writeU16BE buf 26 6us
            buf.[28] <- ChunkType.FORWARD_TSN
            buf.[29] <- ChunkType.RE_CONFIG
            buf.[30] <- 0uy
            buf.[31] <- 0uy
            32

        | CookieEcho cookie ->
            buf.[0] <- ChunkType.COOKIE_ECHO
            buf.[1] <- 0uy
            let chunkLen = 4 + cookie.Length
            writeU16BE buf 2 (uint16 chunkLen)
            cookie.CopyTo(buf.Slice(4))
            let padded = (chunkLen + 3) &&& ~~~3
            for i in chunkLen .. padded - 1 do buf.[i] <- 0uy
            padded

        | CookieAck ->
            buf.[0] <- ChunkType.COOKIE_ACK
            buf.[1] <- 0uy
            writeU16BE buf 2 4us
            4

        | Data(tsn, streamId, streamSeq, ppid, data, unordered, beginF, endF) ->
            buf.[0] <- ChunkType.DATA
            let mutable flags = 0uy
            if unordered then flags <- flags ||| 0x04uy
            if beginF then flags <- flags ||| 0x02uy
            if endF then flags <- flags ||| 0x01uy
            buf.[1] <- flags
            let chunkLen = 16 + data.Length
            writeU16BE buf 2 (uint16 chunkLen)
            writeU32BE buf 4 tsn
            writeU16BE buf 8 streamId
            writeU16BE buf 10 streamSeq
            writeU32BE buf 12 ppid
            data.CopyTo(buf.Slice(16))
            let padded = (chunkLen + 3) &&& ~~~3
            for i in chunkLen .. padded - 1 do buf.[i] <- 0uy
            padded

        | Sack(cumTsn, aRwnd, gaps, dups) ->
            buf.[0] <- ChunkType.SACK
            buf.[1] <- 0uy
            let chunkLen = 16 + gaps.Length * 4 + dups.Length * 4
            writeU16BE buf 2 (uint16 chunkLen)
            writeU32BE buf 4 cumTsn
            writeU32BE buf 8 aRwnd
            writeU16BE buf 12 (uint16 gaps.Length)
            writeU16BE buf 14 (uint16 dups.Length)
            let mutable off = 16
            for (gStart, gEnd) in gaps do
                writeU16BE buf off gStart
                writeU16BE buf (off + 2) gEnd
                off <- off + 4
            for dup in dups do
                writeU32BE buf off dup
                off <- off + 4
            let padded = (chunkLen + 3) &&& ~~~3
            for i in chunkLen .. padded - 1 do buf.[i] <- 0uy
            padded

        | Heartbeat info ->
            buf.[0] <- ChunkType.HEARTBEAT
            buf.[1] <- 0uy
            let paramLen = 4 + info.Length
            let chunkLen = 4 + paramLen
            writeU16BE buf 2 (uint16 chunkLen)
            writeU16BE buf 4 1us
            writeU16BE buf 6 (uint16 paramLen)
            info.CopyTo(buf.Slice(8))
            let padded = (chunkLen + 3) &&& ~~~3
            for i in chunkLen .. padded - 1 do buf.[i] <- 0uy
            padded

        | HeartbeatAck info ->
            buf.[0] <- ChunkType.HEARTBEAT_ACK
            buf.[1] <- 0uy
            let paramLen = 4 + info.Length
            let chunkLen = 4 + paramLen
            writeU16BE buf 2 (uint16 chunkLen)
            writeU16BE buf 4 1us
            writeU16BE buf 6 (uint16 paramLen)
            info.CopyTo(buf.Slice(8))
            let padded = (chunkLen + 3) &&& ~~~3
            for i in chunkLen .. padded - 1 do buf.[i] <- 0uy
            padded

        | ForwardTsn(newTsn, streams) ->
            buf.[0] <- ChunkType.FORWARD_TSN
            buf.[1] <- 0uy
            let chunkLen = 8 + streams.Length * 4
            writeU16BE buf 2 (uint16 chunkLen)
            writeU32BE buf 4 newTsn
            let mutable off = 8
            for (sid, sseq) in streams do
                writeU16BE buf off sid
                writeU16BE buf (off + 2) sseq
                off <- off + 4
            chunkLen

        | ReConfig parameters ->
            buf.[0] <- ChunkType.RE_CONFIG
            buf.[1] <- 0uy
            let mutable off = 4
            for p in parameters do
                let written = serializeReConfigParam p (buf.Slice(off))
                off <- off + written
            writeU16BE buf 2 (uint16 off)
            off

        | InitAck(tag, rwnd, numOut, numIn, tsn, cookie) ->
            buf.[0] <- ChunkType.INIT_ACK
            buf.[1] <- 0uy
            let cookieParamLen = (4 + cookie.Length + 3) &&& ~~~3
            let fwdTsnParamLen = 4
            let supExtParamLen = 8
            let valueLen = 16 + cookieParamLen + fwdTsnParamLen + supExtParamLen
            let chunkLen = 4 + valueLen
            writeU16BE buf 2 (uint16 chunkLen)
            writeU32BE buf 4 tag
            writeU32BE buf 8 rwnd
            writeU16BE buf 12 numOut
            writeU16BE buf 14 numIn
            writeU32BE buf 16 tsn
            // State Cookie parameter (type=7)
            writeU16BE buf 20 7us
            writeU16BE buf 22 (uint16 (4 + cookie.Length))
            cookie.CopyTo(buf.Slice(24))
            let cookieEnd = 20 + cookieParamLen
            // FORWARD_TSN_SUPPORTED parameter (type=0xC000, length=4)
            writeU16BE buf cookieEnd 0xC000us
            writeU16BE buf (cookieEnd + 2) 4us
            // Supported Extensions parameter (type=0x8008, length=6 -> padded 8)
            let extOff = cookieEnd + 4
            writeU16BE buf extOff 0x8008us
            writeU16BE buf (extOff + 2) 6us
            buf.[extOff + 4] <- ChunkType.FORWARD_TSN
            buf.[extOff + 5] <- ChunkType.RE_CONFIG
            buf.[extOff + 6] <- 0uy
            buf.[extOff + 7] <- 0uy
            let padded = (chunkLen + 3) &&& ~~~3
            for i in chunkLen .. padded - 1 do buf.[i] <- 0uy
            padded

        | UnknownChunk _ ->
            0

    let serialize (pkt: SctpPacket) (buf: Span<byte>) : int =
        writeU16BE buf 0 pkt.SrcPort
        writeU16BE buf 2 pkt.DstPort
        writeU32BE buf 4 pkt.VerificationTag
        // Checksum placeholder
        buf.[8] <- 0uy; buf.[9] <- 0uy; buf.[10] <- 0uy; buf.[11] <- 0uy

        let mutable offset = 12
        for chunk in pkt.Chunks do
            let written = serializeChunk chunk (buf.Slice(offset))
            offset <- offset + written

        // Compute and write CRC32c checksum (little-endian per RFC 3309 / real implementations)
        let checksum = computeCrc32c (buf.Slice(0, offset))
        buf.[8] <- byte checksum
        buf.[9] <- byte (checksum >>> 8)
        buf.[10] <- byte (checksum >>> 16)
        buf.[11] <- byte (checksum >>> 24)

        offset


/// Data Channel state
type DataChannelState = Opening | Open | Closing | Closed

/// DataChannel configuration options (RFC 8832 / W3C RTCDataChannelInit)
type DataChannelOptions = {
    Ordered: bool
    MaxRetransmits: uint16 option
    MaxPacketLifeTime: uint16 option
    Protocol: string
    Negotiated: bool
    Id: uint16 option
} with
    static member Default = {
        Ordered = true
        MaxRetransmits = None
        MaxPacketLifeTime = None
        Protocol = ""
        Negotiated = false
        Id = None
    }

/// A single DataChannel within an SCTP association
type DataChannel = {
    StreamId: uint16
    Label: string
    Protocol: string
    Ordered: bool
    MaxRetransmits: uint16 option
    MaxPacketLifeTime: uint16 option
    Negotiated: bool
    mutable State: DataChannelState
    mutable BufferedAmount: uint64
}

/// SCTP association state
type SctpState = | SctpNew | SctpInitSent | SctpCookieEchoed | SctpEstablished | SctpClosed

/// Events produced by the SCTP association
type SctpEvent =
    | DataChannelOpened of streamId: uint16 * label: string * protocol: string
    | DataChannelMessage of streamId: uint16 * data: byte array * isBinary: bool
    | DataChannelClosed of streamId: uint16
    | SctpEstablishedEvent

type private UnackedChunk = {
    Tsn: uint32
    MessageId: uint64
    StreamId: uint16
    StreamSeq: uint16
    Ppid: uint32
    Payload: byte array
    Unordered: bool
    BeginFlag: bool
    EndFlag: bool
    FirstSentTimeMs: int64
    mutable LastSentTimeMs: int64
    mutable RetransmitCount: int
    mutable MissingReports: int
    mutable GapAcked: bool
    mutable Abandoned: bool
    MaxRetransmits: uint16 option
    MaxPacketLifeTimeMs: uint16 option
}

type private RecvChunk = {
    Tsn: uint32
    StreamId: uint16
    StreamSeq: uint16
    Ppid: uint32
    Data: byte array
    Unordered: bool
    BeginFlag: bool
    EndFlag: bool
}

/// Manages SCTP association state, DataChannel creation, fragmentation, reliability,
/// congestion control, PR-SCTP, and RE-CONFIG stream reset.
type SctpAssociation(localPort: uint16, remotePort: uint16) =
    [<Literal>]
    let MaxMtuPayload = 1200
    [<Literal>]
    let MaxMessageSize = 262144
    [<Literal>]
    let RtoInitialMs = 1000L
    [<Literal>]
    let RtoMinMs = 200L
    [<Literal>]
    let RtoMaxMs = 60000L

    let tsnLt (a: uint32) (b: uint32) = int32 (a - b) < 0
    let tsnLe (a: uint32) (b: uint32) = int32 (a - b) <= 0
    let tsnGt (a: uint32) (b: uint32) = int32 (a - b) > 0
    let ssnLe (a: uint16) (b: uint16) = int16 (a - b) <= 0s

    let mutable state = SctpNew
    let mutable localVerTag = uint32 (Random.Shared.Next(1, Int32.MaxValue))
    let mutable remoteVerTag = 0u
    let mutable localTsn = uint32 (Random.Shared.Next(1, Int32.MaxValue))
    let mutable sendCumTsn = localTsn - 1u
    let mutable recvCumTsn = 0u
    let mutable recvCumTsnInitialized = false
    let mutable nextStreamId = 0us
    let mutable streamIdExplicitlySet = false
    let mutable localSeqByStream = Map.empty<uint16, uint16>
    let mutable nextMessageId = 1UL

    // Congestion control & RTT state (RFC 4960)
    let mutable cwnd = 4 * MaxMtuPayload
    let mutable ssthresh = 65535
    let mutable partialBytesAcked = 0
    let mutable peerRwnd = 65535u
    let mutable rtoMs = RtoInitialMs
    let mutable srtt = 0.0
    let mutable rttvar = 0.0
    let mutable rttInitialized = false
    let mutable lastTickMs = 0L

    // Transmit queues
    let unackedQueue = ResizeArray<UnackedChunk>()
    let pendingTxQueue = Queue<UnackedChunk>()

    // Receive-side reassembly & ordering state
    let receivedOutOfOrder = HashSet<uint32>()
    let recvPending = Dictionary<uint32, RecvChunk>()
    let recvExpectedSeq = Dictionary<uint16, uint16>()

    // RE-CONFIG (RFC 6525) state
    let mutable nextReconfigReqSeq = localTsn
    let mutable lastPeerReconfigReqSeq = 0u
    let mutable hasPeerReconfigReq = false
    let processedPeerReconfigReqs = HashSet<uint32>()
    let pendingReconfigRequests = Dictionary<uint32, uint16 list>()

    let channels = ConcurrentDictionary<uint16, DataChannel>()
    let events = ConcurrentQueue<SctpEvent>()

    let serializePacket (chunks: SctpChunk list) (vtag: uint32) (extraCap: int) : byte array =
        let pkt = {
            SrcPort = localPort
            DstPort = remotePort
            VerificationTag = vtag
            Chunks = chunks
        }
        let buf = Array.zeroCreate<byte> (max 128 extraCap)
        let len = SctpPacket.serialize pkt (buf.AsSpan())
        buf.[..len-1]

    let addBufferedAmount (streamId: uint16) (delta: int64) =
        match channels.TryGetValue(streamId) with
        | true, dc ->
            let next = int64 dc.BufferedAmount + delta
            dc.BufferedAmount <- if next > 0L then uint64 next else 0UL
        | _ -> ()

    let getExpectedSeq (sid: uint16) =
        match recvExpectedSeq.TryGetValue(sid) with
        | true, s -> s
        | _ -> 0us

    let deliverMessage (streamId: uint16) (ppid: uint32) (payload: byte array) =
        match ppid with
        | PayloadProtocol.DCEP ->
            if payload.Length >= 1 then
                match payload.[0] with
                | DcepType.DATA_CHANNEL_OPEN when payload.Length >= 12 ->
                    let channelType = payload.[1]
                    let _priority = (uint16 payload.[2] <<< 8) ||| uint16 payload.[3]
                    let reliability =
                        (uint32 payload.[4] <<< 24) ||| (uint32 payload.[5] <<< 16) |||
                        (uint32 payload.[6] <<< 8) ||| uint32 payload.[7]
                    let ordered = (channelType &&& 0x80uy) = 0uy
                    let baseType = channelType &&& 0x7Fuy
                    let maxRetransmits, maxLife =
                        match baseType with
                        | 0x01uy -> Some (uint16 reliability), None
                        | 0x02uy -> None, Some (uint16 reliability)
                        | _ -> None, None
                    let labelLen = int ((uint16 payload.[8] <<< 8) ||| uint16 payload.[9])
                    let protocolLen = int ((uint16 payload.[10] <<< 8) ||| uint16 payload.[11])
                    let label =
                        if labelLen > 0 && payload.Length >= 12 + labelLen
                        then Text.Encoding.UTF8.GetString(payload, 12, labelLen)
                        else ""
                    let protocol =
                        if protocolLen > 0 && payload.Length >= 12 + labelLen + protocolLen
                        then Text.Encoding.UTF8.GetString(payload, 12 + labelLen, protocolLen)
                        else ""
                    let dc = {
                        StreamId = streamId
                        Label = label
                        Protocol = protocol
                        Ordered = ordered
                        MaxRetransmits = maxRetransmits
                        MaxPacketLifeTime = maxLife
                        Negotiated = false
                        State = DataChannelState.Open
                        BufferedAmount = 0UL
                    }
                    channels.[streamId] <- dc
                    events.Enqueue (DataChannelOpened(streamId, label, protocol))
                | DcepType.DATA_CHANNEL_ACK ->
                    match channels.TryGetValue(streamId) with
                    | true, dc ->
                        dc.State <- DataChannelState.Open
                        events.Enqueue (DataChannelOpened(streamId, dc.Label, dc.Protocol))
                    | _ -> ()
                | _ -> ()
        | PayloadProtocol.STRING | PayloadProtocol.STRING_EMPTY ->
            events.Enqueue (DataChannelMessage(streamId, payload, false))
        | PayloadProtocol.BINARY | PayloadProtocol.BINARY_EMPTY ->
            events.Enqueue (DataChannelMessage(streamId, payload, true))
        | _ -> ()

    let reassembleChunks (chunks: RecvChunk list) : byte array =
        match chunks with
        | [ single ] -> single.Data
        | _ ->
            let totalLen = chunks |> List.sumBy (fun c -> c.Data.Length)
            let result = Array.zeroCreate<byte> totalLen
            let mutable off = 0
            for c in chunks do
                Buffer.BlockCopy(c.Data, 0, result, off, c.Data.Length)
                off <- off + c.Data.Length
            result

    let tryDeliver () =
        let mutable progress = true
        while progress do
            progress <- false
            let sorted =
                recvPending.Values
                |> Seq.sortWith (fun a b -> if tsnLt a.Tsn b.Tsn then -1 elif a.Tsn = b.Tsn then 0 else 1)
                |> Seq.toList

            // 1. Deliver any complete unordered messages
            for c in sorted do
                if c.Unordered && c.BeginFlag && recvPending.ContainsKey(c.Tsn) then
                    let mutable complete = false
                    let mutable curTsn = c.Tsn
                    let mutable parts = []
                    let mutable keepGoing = true
                    while keepGoing do
                        match recvPending.TryGetValue(curTsn) with
                        | true, part when part.Unordered && part.StreamId = c.StreamId ->
                            parts <- part :: parts
                            if part.EndFlag then
                                complete <- true
                                keepGoing <- false
                            else
                                curTsn <- curTsn + 1u
                        | _ ->
                            keepGoing <- false
                    if complete then
                        let orderedParts = List.rev parts
                        for p in orderedParts do recvPending.Remove(p.Tsn) |> ignore
                        let payload = reassembleChunks orderedParts
                        deliverMessage c.StreamId c.Ppid payload
                        progress <- true

            // 2. Deliver any complete ordered messages matching expected StreamSeq per stream
            let streams =
                recvPending.Values
                |> Seq.filter (fun c -> not c.Unordered)
                |> Seq.map (fun c -> c.StreamId)
                |> Seq.distinct
                |> Seq.toList

            for sid in streams do
                let mutable streamProgress = true
                while streamProgress do
                    streamProgress <- false
                    let expected = getExpectedSeq sid
                    let startOpt =
                        recvPending.Values
                        |> Seq.filter (fun c -> not c.Unordered && c.StreamId = sid && c.BeginFlag && c.StreamSeq = expected)
                        |> Seq.sortWith (fun a b -> if tsnLt a.Tsn b.Tsn then -1 elif a.Tsn = b.Tsn then 0 else 1)
                        |> Seq.tryHead
                    match startOpt with
                    | Some first ->
                        let mutable complete = false
                        let mutable curTsn = first.Tsn
                        let mutable parts = []
                        let mutable keepGoing = true
                        while keepGoing do
                            match recvPending.TryGetValue(curTsn) with
                            | true, part when not part.Unordered && part.StreamId = sid && part.StreamSeq = expected ->
                                parts <- part :: parts
                                if part.EndFlag then
                                    complete <- true
                                    keepGoing <- false
                                else
                                    curTsn <- curTsn + 1u
                            | _ ->
                                keepGoing <- false
                        if complete then
                            let orderedParts = List.rev parts
                            for p in orderedParts do recvPending.Remove(p.Tsn) |> ignore
                            recvExpectedSeq.[sid] <- expected + 1us
                            let payload = reassembleChunks orderedParts
                            deliverMessage sid first.Ppid payload
                            streamProgress <- true
                            progress <- true
                    | None -> ()

    let buildSack (dupTsns: uint32 list) : byte array =
        let oooSorted =
            receivedOutOfOrder
            |> Seq.filter (fun t -> tsnGt t recvCumTsn)
            |> Seq.sortWith (fun a b -> if tsnLt a b then -1 elif a = b then 0 else 1)
            |> Seq.toArray

        let gaps = ResizeArray<uint16 * uint16>()
        if oooSorted.Length > 0 then
            let mutable runStart = oooSorted.[0]
            let mutable runEnd = oooSorted.[0]
            for i in 1 .. oooSorted.Length - 1 do
                let t = oooSorted.[i]
                if t = runEnd + 1u then
                    runEnd <- t
                else
                    let sOff = uint16 (runStart - recvCumTsn)
                    let eOff = uint16 (runEnd - recvCumTsn)
                    gaps.Add(sOff, eOff)
                    runStart <- t
                    runEnd <- t
            gaps.Add(uint16 (runStart - recvCumTsn), uint16 (runEnd - recvCumTsn))

        let gapList = gaps |> Seq.toList
        let cap = 64 + gapList.Length * 4 + dupTsns.Length * 4
        serializePacket [ Sack(recvCumTsn, 65535u, gapList, dupTsns) ] remoteVerTag cap

    let advanceRecvCumTsn () =
        while receivedOutOfOrder.Contains(recvCumTsn + 1u) do
            recvCumTsn <- recvCumTsn + 1u
            receivedOutOfOrder.Remove(recvCumTsn) |> ignore

    let buildDataChunks (streamId: uint16) (ppid: uint32) (data: byte array) (forceOrdered: bool option) : UnackedChunk list =
        if data.Length > MaxMessageSize then
            invalidArg (nameof data) $"SCTP message size {data.Length} exceeds max message size {MaxMessageSize}"

        let ordered, maxRetx, maxLife =
            match channels.TryGetValue(streamId) with
            | true, dc ->
                let ord = forceOrdered |> Option.defaultValue dc.Ordered
                ord, dc.MaxRetransmits, dc.MaxPacketLifeTime
            | _ ->
                let ord = forceOrdered |> Option.defaultValue true
                ord, None, None

        let unordered = not ordered
        let streamSeq =
            if unordered then 0us
            else
                let s = localSeqByStream |> Map.tryFind streamId |> Option.defaultValue 0us
                localSeqByStream <- Map.add streamId (s + 1us) localSeqByStream
                s

        let msgId = nextMessageId
        nextMessageId <- nextMessageId + 1UL

        let fragments =
            if data.Length = 0 then
                [ ([||], true, true) ]
            else
                let count = (data.Length + MaxMtuPayload - 1) / MaxMtuPayload
                [
                    for i in 0 .. count - 1 do
                        let start = i * MaxMtuPayload
                        let len = min MaxMtuPayload (data.Length - start)
                        let slice = Array.zeroCreate<byte> len
                        Buffer.BlockCopy(data, start, slice, 0, len)
                        yield (slice, i = 0, i = count - 1)
                ]

        fragments
        |> List.map (fun (frag, beginF, endF) ->
            let tsn = localTsn
            localTsn <- localTsn + 1u
            {
                Tsn = tsn
                MessageId = msgId
                StreamId = streamId
                StreamSeq = streamSeq
                Ppid = ppid
                Payload = frag
                Unordered = unordered
                BeginFlag = beginF
                EndFlag = endF
                FirstSentTimeMs = lastTickMs
                LastSentTimeMs = lastTickMs
                RetransmitCount = 0
                MissingReports = 0
                GapAcked = false
                Abandoned = false
                MaxRetransmits = maxRetx
                MaxPacketLifeTimeMs = maxLife
            })

    let enqueueAndSerialize (chunks: UnackedChunk list) : byte array list =
        chunks
        |> List.map (fun c ->
            unackedQueue.Add(c)
            addBufferedAmount c.StreamId (int64 c.Payload.Length)
            let chunk = Data(c.Tsn, c.StreamId, c.StreamSeq, c.Ppid, c.Payload, c.Unordered, c.BeginFlag, c.EndFlag)
            serializePacket [ chunk ] remoteVerTag (48 + c.Payload.Length))

    let advanceForwardTsnHead () : byte array option =
        let mutable advanced = false
        let mutable newCum = sendCumTsn
        let abandonedStreams = Dictionary<uint16, uint16>()
        let mutable removeCount = 0

        while removeCount < unackedQueue.Count && (unackedQueue.[removeCount].Abandoned || unackedQueue.[removeCount].GapAcked) do
            let c = unackedQueue.[removeCount]
            if tsnGt c.Tsn newCum then newCum <- c.Tsn
            if c.Abandoned && not c.Unordered then
                match abandonedStreams.TryGetValue(c.StreamId) with
                | true, prev when ssnLe prev c.StreamSeq -> abandonedStreams.[c.StreamId] <- c.StreamSeq
                | false, _ -> abandonedStreams.[c.StreamId] <- c.StreamSeq
                | _ -> ()
            removeCount <- removeCount + 1

        if removeCount > 0 then
            unackedQueue.RemoveRange(0, removeCount)
            if tsnGt newCum sendCumTsn then
                sendCumTsn <- newCum
                advanced <- true

        if advanced then
            let streamList =
                abandonedStreams
                |> Seq.map (fun kv -> kv.Key, kv.Value)
                |> Seq.toList
            Some (serializePacket [ ForwardTsn(newCum, streamList) ] remoteVerTag (64 + streamList.Length * 4))
        else None

    let abandonMessage (msgId: uint64) =
        for c in unackedQueue do
            if c.MessageId = msgId && not c.Abandoned then
                c.Abandoned <- true
                if not c.GapAcked then
                    addBufferedAmount c.StreamId -(int64 c.Payload.Length)

    let processSack (cumTsn: uint32) (aRwnd: uint32) (gapBlocks: (uint16 * uint16) list) =
        peerRwnd <- aRwnd
        let mutable bytesAcked = 0
        let mutable rttSample : int64 option = None

        // Remove chunks cumulatively acknowledged
        let mutable removeIdx = 0
        while removeIdx < unackedQueue.Count && tsnLe unackedQueue.[removeIdx].Tsn cumTsn do
            let c = unackedQueue.[removeIdx]
            if not c.GapAcked && not c.Abandoned then
                bytesAcked <- bytesAcked + c.Payload.Length
                addBufferedAmount c.StreamId -(int64 c.Payload.Length)
                if c.RetransmitCount = 0 then
                    rttSample <- Some (max 1L (lastTickMs - c.LastSentTimeMs))
            removeIdx <- removeIdx + 1

        if removeIdx > 0 then
            unackedQueue.RemoveRange(0, removeIdx)
        if tsnGt cumTsn sendCumTsn then
            sendCumTsn <- cumTsn

        // Process gap ack blocks
        let gapAckedSet = HashSet<uint32>()
        let mutable highestAcked = cumTsn
        for (gStart, gEnd) in gapBlocks do
            let startTsn = cumTsn + uint32 gStart
            let endTsn = cumTsn + uint32 gEnd
            if tsnGt endTsn highestAcked then highestAcked <- endTsn
            let mutable t = startTsn
            while tsnLe t endTsn do
                gapAckedSet.Add(t) |> ignore
                t <- t + 1u

        for c in unackedQueue do
            if gapAckedSet.Contains(c.Tsn) then
                if not c.GapAcked && not c.Abandoned then
                    c.GapAcked <- true
                    bytesAcked <- bytesAcked + c.Payload.Length
                    addBufferedAmount c.StreamId -(int64 c.Payload.Length)
                    if c.RetransmitCount = 0 && Option.isNone rttSample then
                        rttSample <- Some (max 1L (lastTickMs - c.LastSentTimeMs))
            elif tsnLt c.Tsn highestAcked && not c.GapAcked && not c.Abandoned then
                c.MissingReports <- c.MissingReports + 1

        // Karn's algorithm + RFC 4960 RTT update
        match rttSample with
        | Some sample ->
            let s = float sample
            if not rttInitialized then
                srtt <- s
                rttvar <- s / 2.0
                rttInitialized <- true
            else
                rttvar <- 0.75 * rttvar + 0.25 * abs (srtt - s)
                srtt <- 0.875 * srtt + 0.125 * s
            let computed = int64 (srtt + max 10.0 (4.0 * rttvar))
            rtoMs <- max RtoMinMs (min RtoMaxMs computed)
        | None -> ()

        // RFC 4960 congestion window update
        if bytesAcked > 0 then
            if cwnd <= ssthresh then
                cwnd <- cwnd + min bytesAcked MaxMtuPayload
            else
                partialBytesAcked <- partialBytesAcked + bytesAcked
                while partialBytesAcked >= cwnd do
                    partialBytesAcked <- partialBytesAcked - cwnd
                    cwnd <- cwnd + MaxMtuPayload

    let handleReConfig (parameters: ReConfigParam list) : byte array option =
        let mutable replyParams = []
        for param in parameters do
            match param with
            | OutgoingSsnResetRequest(reqSeq, _respSeq, _lastTsn, streams) ->
                if processedPeerReconfigReqs.Contains(reqSeq) then
                    replyParams <- replyParams @ [ ReConfigResponse(reqSeq, ReConfigResult.SUCCESS_NOTHING_TO_DO) ]
                else
                    processedPeerReconfigReqs.Add(reqSeq) |> ignore
                    lastPeerReconfigReqSeq <- reqSeq
                    hasPeerReconfigReq <- true
                    let mutable alreadyClosing = true
                    for sid in streams do
                        recvExpectedSeq.[sid] <- 0us
                        match channels.TryGetValue(sid) with
                        | true, dc ->
                            if dc.State <> DataChannelState.Closing && dc.State <> DataChannelState.Closed then
                                alreadyClosing <- false
                            if dc.State <> DataChannelState.Closed then
                                dc.State <- DataChannelState.Closed
                                events.Enqueue (DataChannelClosed sid)
                        | _ -> ()
                    replyParams <- replyParams @ [ ReConfigResponse(reqSeq, ReConfigResult.SUCCESS_PERFORMED) ]
                    // If remote initiated close and we haven't reset our outgoing side yet, send reciprocal outgoing reset
                    if not alreadyClosing && streams.Length > 0 then
                        let outReqSeq = nextReconfigReqSeq
                        nextReconfigReqSeq <- nextReconfigReqSeq + 1u
                        pendingReconfigRequests.[outReqSeq] <- streams
                        replyParams <- replyParams @ [ OutgoingSsnResetRequest(outReqSeq, reqSeq, localTsn - 1u, streams) ]

            | IncomingSsnResetRequest(reqSeq, streams) ->
                lastPeerReconfigReqSeq <- reqSeq
                hasPeerReconfigReq <- true
                for sid in streams do
                    localSeqByStream <- Map.add sid 0us localSeqByStream
                replyParams <- replyParams @ [ ReConfigResponse(reqSeq, ReConfigResult.SUCCESS_PERFORMED) ]

            | ReConfigResponse(respSeq, result) ->
                match pendingReconfigRequests.TryGetValue(respSeq) with
                | true, streams ->
                    pendingReconfigRequests.Remove(respSeq) |> ignore
                    if result = ReConfigResult.SUCCESS_PERFORMED || result = ReConfigResult.SUCCESS_NOTHING_TO_DO then
                        for sid in streams do
                            localSeqByStream <- Map.add sid 0us localSeqByStream
                            match channels.TryGetValue(sid) with
                            | true, dc when dc.State = DataChannelState.Closing ->
                                dc.State <- DataChannelState.Closed
                                events.Enqueue (DataChannelClosed sid)
                            | _ -> ()
                | _ -> ()

            | UnknownReConfigParam _ -> ()

        if List.isEmpty replyParams then None
        else Some (serializePacket [ ReConfig replyParams ] remoteVerTag 256)

    member _.State = state
    member _.Events = events
    member _.Channels = channels
    member _.Cwnd = cwnd
    member _.Ssthresh = ssthresh
    member _.RtoMs = rtoMs
    member _.FlightSize =
        unackedQueue
        |> Seq.sumBy (fun c -> if not c.GapAcked && not c.Abandoned then c.Payload.Length else 0)
    member _.BufferedAmount(streamId: uint16) : uint64 =
        match channels.TryGetValue(streamId) with
        | true, dc -> dc.BufferedAmount
        | _ -> 0UL
    member _.TotalBufferedAmount : uint64 =
        channels.Values |> Seq.sumBy (fun dc -> dc.BufferedAmount)

    /// Create the SCTP INIT packet to start the association handshake
    member _.CreateInit () : byte array =
        state <- SctpInitSent
        streamIdExplicitlySet <- true
        let pkt = {
            SrcPort = localPort
            DstPort = remotePort
            VerificationTag = 0u  // Must be 0 in INIT
            Chunks = [
                Init(localVerTag, 65535u, 1024us, 1024us, localTsn)
            ]
        }
        let buf = Array.zeroCreate<byte> 64
        let len = SctpPacket.serialize pkt (buf.AsSpan())
        buf.[..len-1]

    /// Handle an incoming SCTP packet, return optional response packet
    member this.HandlePacket (data: ReadOnlySpan<byte>) : byte array option =
        match SctpPacket.parse data with
        | None -> None
        | Some pkt ->
            let mutable response: byte array option = None
            let mutable needSack = false
            let dupTsns = ResizeArray<uint32>()

            for chunk in pkt.Chunks do
                match chunk with
                | Init(tag, aRwnd, _numOut, _numIn, tsn) ->
                    remoteVerTag <- tag
                    peerRwnd <- aRwnd
                    recvCumTsn <- tsn - 1u
                    recvCumTsnInitialized <- true
                    if not streamIdExplicitlySet && nextStreamId = 0us && channels.IsEmpty then
                        nextStreamId <- 1us  // odd IDs for DTLS/SCTP server per RFC 8832
                    let cookie = Array.zeroCreate<byte> 8
                    cookie.[0] <- byte (tag >>> 24); cookie.[1] <- byte (tag >>> 16)
                    cookie.[2] <- byte (tag >>> 8); cookie.[3] <- byte tag
                    cookie.[4] <- byte (tsn >>> 24); cookie.[5] <- byte (tsn >>> 16)
                    cookie.[6] <- byte (tsn >>> 8); cookie.[7] <- byte tsn
                    let initAck = InitAck(localVerTag, 65535u, 1024us, 1024us, localTsn, cookie)
                    response <- Some (serializePacket [ initAck ] remoteVerTag 128)

                | InitAck(tag, aRwnd, _numOut, _numIn, tsn, cookie) ->
                    remoteVerTag <- tag
                    peerRwnd <- aRwnd
                    recvCumTsn <- tsn - 1u
                    recvCumTsnInitialized <- true
                    state <- SctpCookieEchoed
                    response <- Some (serializePacket [ CookieEcho cookie ] remoteVerTag (64 + cookie.Length))

                | CookieEcho _cookie ->
                    state <- SctpEstablished
                    events.Enqueue SctpEstablishedEvent
                    response <- Some (serializePacket [ CookieAck ] remoteVerTag 32)

                | CookieAck ->
                    state <- SctpEstablished
                    events.Enqueue SctpEstablishedEvent

                | Data(tsn, streamId, streamSeq, ppid, userData, unordered, beginF, endF) ->
                    if not recvCumTsnInitialized then
                        recvCumTsn <- tsn - 1u
                        recvCumTsnInitialized <- true

                    needSack <- true
                    if tsnLe tsn recvCumTsn || receivedOutOfOrder.Contains(tsn) then
                        dupTsns.Add(tsn)
                    else
                        receivedOutOfOrder.Add(tsn) |> ignore
                        recvPending.[tsn] <- {
                            Tsn = tsn
                            StreamId = streamId
                            StreamSeq = streamSeq
                            Ppid = ppid
                            Data = userData
                            Unordered = unordered
                            BeginFlag = beginF
                            EndFlag = endF
                        }
                        advanceRecvCumTsn ()
                        tryDeliver ()

                | Sack(cumTsn, aRwnd, gaps, _dups) ->
                    processSack cumTsn aRwnd gaps
                    match advanceForwardTsnHead () with
                    | Some fwd -> response <- Some fwd
                    | None -> ()

                | Heartbeat info ->
                    response <- Some (serializePacket [ HeartbeatAck info ] remoteVerTag (32 + info.Length))

                | ForwardTsn(newTsn, streams) ->
                    if not recvCumTsnInitialized || tsnGt newTsn recvCumTsn then
                        recvCumTsn <- newTsn
                        recvCumTsnInitialized <- true

                    // Remove any OOO records <= newTsn, then advance across contiguous already-received TSNs
                    let toRemoveOoo =
                        receivedOutOfOrder
                        |> Seq.filter (fun t -> tsnLe t recvCumTsn)
                        |> Seq.toList
                    for t in toRemoveOoo do receivedOutOfOrder.Remove(t) |> ignore
                    advanceRecvCumTsn ()

                    // Advance stream sequence numbers per RFC 3758 before delivering complete buffered messages
                    for (sid, sseq) in streams do
                        let cur = getExpectedSeq sid
                        if ssnLe cur sseq then
                            recvExpectedSeq.[sid] <- sseq + 1us

                    // Fallback if sender sent ForwardTsn without stream entries
                    if List.isEmpty streams then
                        let remainingStreams =
                            recvPending.Values
                            |> Seq.filter (fun c -> not c.Unordered && c.BeginFlag)
                            |> Seq.groupBy (fun c -> c.StreamId)
                            |> Seq.toList
                        for (sid, chunks) in remainingStreams do
                            let cur = getExpectedSeq sid
                            let hasExpected = chunks |> Seq.exists (fun c -> c.StreamSeq = cur)
                            if not hasExpected then
                                let minSeq =
                                    chunks
                                    |> Seq.map (fun c -> c.StreamSeq)
                                    |> Seq.sortWith (fun a b -> if a = b then 0 elif ssnLe a b then -1 else 1)
                                    |> Seq.head
                                recvExpectedSeq.[sid] <- minSeq

                    // Deliver any complete messages that were waiting on skipped TSNs
                    tryDeliver ()

                    // Discard any remaining orphaned/incomplete chunks <= newTsn
                    let orphaned =
                        recvPending.Keys
                        |> Seq.filter (fun t -> tsnLe t newTsn)
                        |> Seq.toList
                    for t in orphaned do recvPending.Remove(t) |> ignore

                    needSack <- true

                | ReConfig parameters ->
                    match handleReConfig parameters with
                    | Some resp -> response <- Some resp
                    | None -> ()

                | _ -> ()

            if needSack && Option.isNone response then
                response <- Some (buildSack (dupTsns |> Seq.toList))

            response

    /// Advance RTO / PR-SCTP timers; returns packets to transmit (retransmissions and/or FORWARD-TSN).
    member _.Tick(nowMs: int64) : byte array list =
        lastTickMs <- max lastTickMs nowMs
        let mutable outPackets = []
        let mutable rtoTriggered = false
        let mutable anyAbandoned = false

        let snapshot = unackedQueue |> Seq.toList
        for c in snapshot do
            if not c.GapAcked && not c.Abandoned then
                let lifeExpired =
                    match c.MaxPacketLifeTimeMs with
                    | Some life -> (nowMs - c.FirstSentTimeMs) >= int64 life
                    | None -> false
                let rtoExpired = (nowMs - c.LastSentTimeMs) >= rtoMs
                let fastRetx = c.MissingReports >= 3

                if lifeExpired || rtoExpired || fastRetx then
                    let retxExhausted =
                        match c.MaxRetransmits with
                        | Some maxR -> c.RetransmitCount >= int maxR
                        | None -> false

                    if lifeExpired || retxExhausted then
                        abandonMessage c.MessageId
                        anyAbandoned <- true
                    else
                        if rtoExpired && not rtoTriggered then
                            rtoTriggered <- true
                            ssthresh <- max (cwnd / 2) (4 * MaxMtuPayload)
                            cwnd <- MaxMtuPayload
                            partialBytesAcked <- 0
                            rtoMs <- min RtoMaxMs (rtoMs * 2L)
                        elif fastRetx && not rtoTriggered then
                            ssthresh <- max (cwnd / 2) (4 * MaxMtuPayload)
                            cwnd <- ssthresh
                            partialBytesAcked <- 0

                        c.RetransmitCount <- c.RetransmitCount + 1
                        c.LastSentTimeMs <- nowMs
                        c.MissingReports <- 0
                        let pkt =
                            serializePacket
                                [ Data(c.Tsn, c.StreamId, c.StreamSeq, c.Ppid, c.Payload, c.Unordered, c.BeginFlag, c.EndFlag) ]
                                remoteVerTag
                                (48 + c.Payload.Length)
                        outPackets <- outPackets @ [ pkt ]

        if anyAbandoned then
            match advanceForwardTsnHead () with
            | Some fwd -> outPackets <- outPackets @ [ fwd ]
            | None -> ()

        // Drain any queued packets if cwnd allows
        let mutable flight =
            unackedQueue
            |> Seq.sumBy (fun c -> if not c.GapAcked && not c.Abandoned then c.Payload.Length else 0)
        while pendingTxQueue.Count > 0 && flight < cwnd do
            let c = pendingTxQueue.Dequeue()
            c.LastSentTimeMs <- nowMs
            unackedQueue.Add(c)
            flight <- flight + c.Payload.Length
            let pkt =
                serializePacket
                    [ Data(c.Tsn, c.StreamId, c.StreamSeq, c.Ppid, c.Payload, c.Unordered, c.BeginFlag, c.EndFlag) ]
                    remoteVerTag
                    (48 + c.Payload.Length)
            outPackets <- outPackets @ [ pkt ]

        outPackets

    /// Create a DataChannel with full DataChannelOptions (including negotiated=true and PR-SCTP).
    /// Returns (streamId, Some dcepPacket) for DCEP channels, or (streamId, None) for pre-negotiated channels.
    member this.CreateDataChannelWithOptions (label: string, options: DataChannelOptions) : uint16 * byte array option =
        let streamId =
            if options.Negotiated then
                match options.Id with
                | Some id -> id
                | None ->
                    let mutable sid = nextStreamId
                    while channels.ContainsKey(sid) do sid <- sid + 2us
                    nextStreamId <- sid + 2us
                    sid
            else
                let mutable sid = nextStreamId
                while channels.ContainsKey(sid) do sid <- sid + 2us
                nextStreamId <- sid + 2us
                sid

        let dc = {
            StreamId = streamId
            Label = label
            Protocol = options.Protocol
            Ordered = options.Ordered
            MaxRetransmits = options.MaxRetransmits
            MaxPacketLifeTime = options.MaxPacketLifeTime
            Negotiated = options.Negotiated
            State = if options.Negotiated then DataChannelState.Open else DataChannelState.Opening
            BufferedAmount = 0UL
        }
        channels.[streamId] <- dc

        if options.Negotiated then
            events.Enqueue (DataChannelOpened(streamId, label, options.Protocol))
            (streamId, None)
        else
            let labelBytes = Text.Encoding.UTF8.GetBytes(label)
            let protocolBytes = Text.Encoding.UTF8.GetBytes(options.Protocol)
            let dcepLen = 12 + labelBytes.Length + protocolBytes.Length
            let dcep = Array.zeroCreate<byte> dcepLen
            dcep.[0] <- DcepType.DATA_CHANNEL_OPEN
            let orderedBit = if options.Ordered then 0x00uy else 0x80uy
            let relType, relVal =
                match options.MaxRetransmits, options.MaxPacketLifeTime with
                | Some r, _ -> 0x01uy, uint32 r
                | None, Some ms -> 0x02uy, uint32 ms
                | None, None -> 0x00uy, 0u
            dcep.[1] <- orderedBit ||| relType
            // priority: 0 (default)
            dcep.[4] <- byte (relVal >>> 24)
            dcep.[5] <- byte (relVal >>> 16)
            dcep.[6] <- byte (relVal >>> 8)
            dcep.[7] <- byte relVal
            dcep.[8] <- byte (labelBytes.Length >>> 8)
            dcep.[9] <- byte labelBytes.Length
            dcep.[10] <- byte (protocolBytes.Length >>> 8)
            dcep.[11] <- byte protocolBytes.Length
            Array.Copy(labelBytes, 0, dcep, 12, labelBytes.Length)
            Array.Copy(protocolBytes, 0, dcep, 12 + labelBytes.Length, protocolBytes.Length)

            let packet = this.BuildDataPacket streamId PayloadProtocol.DCEP dcep
            (streamId, Some packet)

    /// Create a DataChannel (client-initiated). Returns the SCTP packet to send.
    member this.CreateDataChannel (label: string) (protocol: string) (ordered: bool) : uint16 * byte array =
        let opts = { DataChannelOptions.Default with Protocol = protocol; Ordered = ordered }
        let sid, pktOpt = this.CreateDataChannelWithOptions(label, opts)
        (sid, pktOpt.Value)

    /// Close a DataChannel via RFC 6525 RE-CONFIG Outgoing SSN Reset Request.
    member _.CloseDataChannel (streamId: uint16) : byte array option =
        match channels.TryGetValue(streamId) with
        | true, dc when dc.State <> DataChannelState.Closed ->
            dc.State <- DataChannelState.Closing
            let reqSeq = nextReconfigReqSeq
            nextReconfigReqSeq <- nextReconfigReqSeq + 1u
            let respSeq = if hasPeerReconfigReq then lastPeerReconfigReqSeq else 0u
            pendingReconfigRequests.[reqSeq] <- [ streamId ]
            let param = OutgoingSsnResetRequest(reqSeq, respSeq, localTsn - 1u, [ streamId ])
            Some (serializePacket [ ReConfig [ param ] ] remoteVerTag 128)
        | _ -> None

    /// Send a string message on a DataChannel, fragmenting into ~1200B MTU packets if needed.
    member _.SendStringPackets (streamId: uint16) (message: string) : byte array list =
        let data = Text.Encoding.UTF8.GetBytes(message)
        let ppid = if data.Length = 0 then PayloadProtocol.STRING_EMPTY else PayloadProtocol.STRING
        buildDataChunks streamId ppid data None |> enqueueAndSerialize

    /// Send binary data on a DataChannel, fragmenting into ~1200B MTU packets if needed.
    member _.SendBinaryPackets (streamId: uint16) (data: byte array) : byte array list =
        let ppid = if data.Length = 0 then PayloadProtocol.BINARY_EMPTY else PayloadProtocol.BINARY
        buildDataChunks streamId ppid data None |> enqueueAndSerialize

    /// Send a string message on a DataChannel (single packet; if > MTU, queues remaining fragments for Tick).
    member this.SendString (streamId: uint16) (message: string) : byte array =
        let data = Text.Encoding.UTF8.GetBytes(message)
        let ppid = if data.Length = 0 then PayloadProtocol.STRING_EMPTY else PayloadProtocol.STRING
        this.BuildDataPacket streamId ppid data

    /// Send binary data on a DataChannel (single packet; if > MTU, queues remaining fragments for Tick).
    member this.SendBinary (streamId: uint16) (data: byte array) : byte array =
        let ppid = if data.Length = 0 then PayloadProtocol.BINARY_EMPTY else PayloadProtocol.BINARY
        this.BuildDataPacket streamId ppid data

    /// Send a DCEP control message on a stream
    member this.SendDcep (streamId: uint16) (data: byte array) : byte array =
        this.BuildDataPacket streamId PayloadProtocol.DCEP data

    member private _.BuildDataPacket (streamId: uint16) (ppid: uint32) (data: byte array) : byte array =
        let forceOrd = if ppid = PayloadProtocol.DCEP then Some true else None
        let chunks = buildDataChunks streamId ppid data forceOrd
        match chunks with
        | [] -> [||]
        | first :: rest ->
            for r in rest do
                addBufferedAmount r.StreamId (int64 r.Payload.Length)
                pendingTxQueue.Enqueue(r)
            (enqueueAndSerialize [ first ]).[0]
