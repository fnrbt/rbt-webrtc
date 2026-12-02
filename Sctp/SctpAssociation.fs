namespace Rbt.WebRtc.Sctp

open System
open System.Collections.Concurrent
open System.Threading

/// SCTP chunk types (RFC 4960)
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

type SctpChunk =
    | Init of initiateTag: uint32 * aRwnd: uint32 * numOutbound: uint16 * numInbound: uint16 * initialTsn: uint32
    | InitAck of initiateTag: uint32 * aRwnd: uint32 * numOutbound: uint16 * numInbound: uint16 * initialTsn: uint32 * cookie: byte array
    | CookieEcho of cookie: byte array
    | CookieAck
    | Data of tsn: uint32 * streamId: uint16 * streamSeq: uint16 * ppid: uint32 * data: byte array * unordered: bool * beginFlag: bool * endFlag: bool
    | Sack of cumulativeTsn: uint32 * aRwnd: uint32 * gapBlocks: (uint16 * uint16) list * dupTsns: uint32 list
    | Heartbeat of info: byte array
    | HeartbeatAck of info: byte array
    | ForwardTsn of newCumulativeTsn: uint32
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
                        ForwardTsn(readU32BE value 0)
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

    let private serializeChunk (chunk: SctpChunk) (buf: Span<byte>) : int =
        match chunk with
        | Init(tag, rwnd, numOut, numIn, tsn) ->
            buf.[0] <- ChunkType.INIT
            buf.[1] <- 0uy
            let valueLen = 16
            writeU16BE buf 2 (uint16 (4 + valueLen))
            writeU32BE buf 4 tag
            writeU32BE buf 8 rwnd
            writeU16BE buf 12 numOut
            writeU16BE buf 14 numIn
            writeU32BE buf 16 tsn
            20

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
            // Wrap info in a Heartbeat Info parameter (type=1)
            let paramLen = 4 + info.Length
            let chunkLen = 4 + paramLen
            writeU16BE buf 2 (uint16 chunkLen)
            writeU16BE buf 4 1us  // param type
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

        | ForwardTsn newTsn ->
            buf.[0] <- ChunkType.FORWARD_TSN
            buf.[1] <- 0uy
            writeU16BE buf 2 8us
            writeU32BE buf 4 newTsn
            8

        | InitAck(tag, rwnd, numOut, numIn, tsn, cookie) ->
            buf.[0] <- ChunkType.INIT_ACK
            buf.[1] <- 0uy
            let cookieParamLen = (4 + cookie.Length + 3) &&& ~~~3  // padded
            let fwdTsnParamLen = 4  // FORWARD_TSN_SUPPORTED param
            let valueLen = 16 + cookieParamLen + fwdTsnParamLen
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

/// A single DataChannel within an SCTP association
type DataChannel = {
    StreamId: uint16
    Label: string
    Protocol: string
    mutable State: DataChannelState
}

/// SCTP association state
type SctpState = | SctpNew | SctpInitSent | SctpCookieEchoed | SctpEstablished | SctpClosed

/// Events produced by the SCTP association
type SctpEvent =
    | DataChannelOpened of streamId: uint16 * label: string * protocol: string
    | DataChannelMessage of streamId: uint16 * data: byte array * isBinary: bool
    | DataChannelClosed of streamId: uint16
    | SctpEstablishedEvent

/// Manages SCTP association state, DataChannel creation, and message framing
type SctpAssociation(localPort: uint16, remotePort: uint16) =
    let mutable state = SctpNew
    let mutable localVerTag = uint32 (Random.Shared.Next())
    let mutable remoteVerTag = 0u
    let mutable localTsn = uint32 (Random.Shared.Next(1, Int32.MaxValue))
    let mutable remoteTsn = 0u  // highest TSN acked
    let mutable nextStreamId = 0us  // even for DTLS client (initiator)
    let mutable localSeqByStream = Map.empty<uint16, uint16>
    let channels = ConcurrentDictionary<uint16, DataChannel>()
    let events = ConcurrentQueue<SctpEvent>()

    member _.State = state
    member _.Events = events
    member _.Channels = channels

    /// Create the SCTP INIT packet to start the association handshake
    member _.CreateInit () : byte array =
        state <- SctpInitSent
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

            for chunk in pkt.Chunks do
                match chunk with
                | Init(tag, _rwnd, _numOut, _numIn, tsn) ->
                    // Server role: received INIT from client, send INIT-ACK with cookie
                    remoteVerTag <- tag
                    remoteTsn <- tsn
                    // Simple state cookie: encode remote tag + tsn
                    let cookie = Array.zeroCreate<byte> 8
                    cookie.[0] <- byte (tag >>> 24); cookie.[1] <- byte (tag >>> 16)
                    cookie.[2] <- byte (tag >>> 8); cookie.[3] <- byte tag
                    cookie.[4] <- byte (tsn >>> 24); cookie.[5] <- byte (tsn >>> 16)
                    cookie.[6] <- byte (tsn >>> 8); cookie.[7] <- byte tsn
                    let initAck = InitAck(localVerTag, 65535u, 1024us, 1024us, localTsn, cookie)
                    let resp = {
                        SrcPort = localPort
                        DstPort = remotePort
                        VerificationTag = remoteVerTag
                        Chunks = [ initAck ]
                    }
                    let buf = Array.zeroCreate<byte> 128
                    let len = SctpPacket.serialize resp (buf.AsSpan())
                    response <- Some buf.[..len-1]

                | InitAck(tag, _rwnd, _numOut, _numIn, _tsn, cookie) ->
                    // Client role: received INIT-ACK from server
                    remoteVerTag <- tag
                    state <- SctpCookieEchoed
                    let resp = {
                        SrcPort = localPort
                        DstPort = remotePort
                        VerificationTag = remoteVerTag
                        Chunks = [ CookieEcho cookie ]
                    }
                    let buf = Array.zeroCreate<byte> (64 + cookie.Length)
                    let len = SctpPacket.serialize resp (buf.AsSpan())
                    response <- Some buf.[..len-1]

                | CookieEcho _cookie ->
                    // Server role: received COOKIE-ECHO, send COOKIE-ACK
                    state <- SctpEstablished
                    events.Enqueue SctpEstablishedEvent
                    let resp = {
                        SrcPort = localPort
                        DstPort = remotePort
                        VerificationTag = remoteVerTag
                        Chunks = [ CookieAck ]
                    }
                    let buf = Array.zeroCreate<byte> 32
                    let len = SctpPacket.serialize resp (buf.AsSpan())
                    response <- Some buf.[..len-1]

                | CookieAck ->
                    // Client role: received COOKIE-ACK
                    state <- SctpEstablished
                    events.Enqueue SctpEstablishedEvent

                | Data(tsn, streamId, streamSeq, ppid, userData, _unordered, _beginF, _endF) ->
                    // Track remote TSN for SACK
                    if tsn >= remoteTsn then remoteTsn <- tsn

                    match ppid with
                    | 50u -> // DCEP
                        this.HandleDcep streamId userData
                    | 51u | 56u -> // String (or empty string)
                        events.Enqueue (DataChannelMessage(streamId, userData, false))
                    | 53u | 57u -> // Binary (or empty binary)
                        events.Enqueue (DataChannelMessage(streamId, userData, true))
                    | _ -> ()

                    // Send SACK
                    let sack = {
                        SrcPort = localPort
                        DstPort = remotePort
                        VerificationTag = remoteVerTag
                        Chunks = [ Sack(tsn, 65535u, [], []) ]
                    }
                    let buf = Array.zeroCreate<byte> 32
                    let len = SctpPacket.serialize sack (buf.AsSpan())
                    response <- Some buf.[..len-1]

                | Sack(_cumTsn, _aRwnd, _gaps, _dups) ->
                    // Ack received — could update send window, but not critical for MVP
                    ()

                | Heartbeat info ->
                    let ack = {
                        SrcPort = localPort
                        DstPort = remotePort
                        VerificationTag = remoteVerTag
                        Chunks = [ HeartbeatAck info ]
                    }
                    let buf = Array.zeroCreate<byte> (32 + info.Length)
                    let len = SctpPacket.serialize ack (buf.AsSpan())
                    response <- Some buf.[..len-1]

                | ForwardTsn newTsn ->
                    if newTsn > remoteTsn then remoteTsn <- newTsn

                | _ -> ()

            response

    member private _.HandleDcep (streamId: uint16) (data: byte array) =
        if data.Length < 1 then ()
        else
            match data.[0] with
            | 0x03uy -> // DATA_CHANNEL_OPEN
                if data.Length >= 12 then
                    let _channelType = data.[1]
                    let _priority = (uint16 data.[2] <<< 8) ||| uint16 data.[3]
                    let _reliability = (uint32 data.[4] <<< 24) ||| (uint32 data.[5] <<< 16) |||
                                       (uint32 data.[6] <<< 8) ||| uint32 data.[7]
                    let labelLen = int ((uint16 data.[8] <<< 8) ||| uint16 data.[9])
                    let protocolLen = int ((uint16 data.[10] <<< 8) ||| uint16 data.[11])
                    let label =
                        if labelLen > 0 && data.Length >= 12 + labelLen
                        then System.Text.Encoding.UTF8.GetString(data, 12, labelLen)
                        else ""
                    let protocol =
                        if protocolLen > 0 && data.Length >= 12 + labelLen + protocolLen
                        then System.Text.Encoding.UTF8.GetString(data, 12 + labelLen, protocolLen)
                        else ""
                    let dc = {
                        StreamId = streamId
                        Label = label
                        Protocol = protocol
                        State = DataChannelState.Open
                    }
                    channels.[streamId] <- dc
                    events.Enqueue (DataChannelOpened(streamId, label, protocol))
            | 0x02uy -> // DATA_CHANNEL_ACK
                match channels.TryGetValue(streamId) with
                | true, dc ->
                    dc.State <- DataChannelState.Open
                    events.Enqueue (DataChannelOpened(streamId, dc.Label, dc.Protocol))
                | _ -> ()
            | _ -> ()

    /// Create a DataChannel (client-initiated). Returns the SCTP packet to send.
    member this.CreateDataChannel (label: string) (protocol: string) (ordered: bool) : uint16 * byte array =
        let streamId = nextStreamId
        nextStreamId <- nextStreamId + 2us  // even IDs for initiator

        let dc = {
            StreamId = streamId
            Label = label
            Protocol = protocol
            State = DataChannelState.Opening
        }
        channels.[streamId] <- dc

        // Build DCEP DATA_CHANNEL_OPEN message
        let labelBytes = System.Text.Encoding.UTF8.GetBytes(label)
        let protocolBytes = System.Text.Encoding.UTF8.GetBytes(protocol)
        let dcepLen = 12 + labelBytes.Length + protocolBytes.Length
        let dcep = Array.zeroCreate<byte> dcepLen
        dcep.[0] <- DcepType.DATA_CHANNEL_OPEN
        dcep.[1] <- if ordered then 0x00uy else 0x80uy  // channel type: ordered=0, unordered=0x80
        // priority: 0 (default)
        // reliability: 0 (default)
        dcep.[8] <- byte (labelBytes.Length >>> 8)
        dcep.[9] <- byte labelBytes.Length
        dcep.[10] <- byte (protocolBytes.Length >>> 8)
        dcep.[11] <- byte protocolBytes.Length
        Array.Copy(labelBytes, 0, dcep, 12, labelBytes.Length)
        Array.Copy(protocolBytes, 0, dcep, 12 + labelBytes.Length, protocolBytes.Length)

        let packet = this.BuildDataPacket streamId PayloadProtocol.DCEP dcep
        (streamId, packet)

    /// Send a string message on a DataChannel
    member this.SendString (streamId: uint16) (message: string) : byte array =
        let data = System.Text.Encoding.UTF8.GetBytes(message)
        let ppid = if data.Length = 0 then PayloadProtocol.STRING_EMPTY else PayloadProtocol.STRING
        this.BuildDataPacket streamId ppid data

    /// Send binary data on a DataChannel
    member this.SendBinary (streamId: uint16) (data: byte array) : byte array =
        let ppid = if data.Length = 0 then PayloadProtocol.BINARY_EMPTY else PayloadProtocol.BINARY
        this.BuildDataPacket streamId ppid data

    /// Send a DCEP control message on a stream
    member this.SendDcep (streamId: uint16) (data: byte array) : byte array =
        this.BuildDataPacket streamId PayloadProtocol.DCEP data

    member private _.BuildDataPacket (streamId: uint16) (ppid: uint32) (data: byte array) : byte array =
        let tsn = localTsn
        localTsn <- localTsn + 1u

        let seq =
            let s = localSeqByStream |> Map.tryFind streamId |> Option.defaultValue 0us
            localSeqByStream <- Map.add streamId (s + 1us) localSeqByStream
            s

        let pkt = {
            SrcPort = localPort
            DstPort = remotePort
            VerificationTag = remoteVerTag
            Chunks = [
                Data(tsn, streamId, seq, ppid, data, false, true, true)
            ]
        }
        let buf = Array.zeroCreate<byte> (32 + data.Length)
        let len = SctpPacket.serialize pkt (buf.AsSpan())
        buf.[..len-1]
