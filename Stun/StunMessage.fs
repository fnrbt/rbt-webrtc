namespace Rbt.WebRtc.Stun

open System
open System.Security.Cryptography
open System.Text
open Rbt.WebRtc
open Rbt.WebRtc.Rtp

module Crc32 =
    let private table =
        [| for i in 0u .. 255u do
            let mutable crc = i
            for _ in 0 .. 7 do
                if crc &&& 1u <> 0u then
                    crc <- (crc >>> 1) ^^^ 0xEDB88320u
                else
                    crc <- crc >>> 1
            yield crc |]

    let ComputeCrc32 (data: Span<byte>) : uint32 =
        let mutable crc = 0xFFFFFFFFu
        for b in data do
            crc <- table.[int ((crc ^^^ uint32 b) &&& 0xFFu)] ^^^ (crc >>> 8)
        crc ^^^ 0xFFFFFFFFu

type StunMessageType =
    | BindingRequest = 0x0001us
    | BindingResponse = 0x0101us
    | BindingErrorResponse = 0x0111us

type StunAttributeType =
    | MappedAddress = 0x0001us
    | Username = 0x0006us
    | MessageIntegrity = 0x0008us
    | ErrorCode = 0x0009us
    | UnknownAttributes = 0x000Aus
    | Realm = 0x0014us
    | Nonce = 0x0015us
    | XorMappedAddress = 0x0020us
    | Software = 0x8022us
    | Fingerprint = 0x8028us
    | IceControlled = 0x8029us
    | IceControlling = 0x802Aus
    | Priority = 0x0024us
    | UseCandidate = 0x0025us

type StunAttribute =
    | MappedAddress of System.Net.IPEndPoint
    | XorMappedAddress of System.Net.IPEndPoint
    | Username of string
    | MessageIntegrity of byte array
    | Fingerprint of uint32
    | Priority of uint32
    | IceControlled of uint64
    | IceControlling of uint64
    | UseCandidate
    | Software of string
    | ErrorCode of int * string
    | UnknownAttribute of uint16 * byte array

type StunMessage = {
    MessageType: StunMessageType
    TransactionId: byte array
    Attributes: StunAttribute list
}

module StunMessage =
    let MagicCookie = 0x2112A442u
    let HeaderSize = 20

    let isStunPacket (data: ReadOnlySpan<byte>) =
        if data.Length < 20 then false
        else
            let firstByte = data.[0]
            let secondByte = data.[1]
            (firstByte &&& 0xC0uy) = 0uy &&
            (data.Length >= 20) &&
            (uint32 data.[4] <<< 24) |||
            (uint32 data.[5] <<< 16) |||
            (uint32 data.[6] <<< 8) |||
            (uint32 data.[7]) = MagicCookie

    let xorAddress (address: System.Net.IPAddress) (port: int) (transactionId: byte array) =
        let xorPort = port ^^^ (int (MagicCookie >>> 16))
        let addressBytes = address.GetAddressBytes()

        let xorAddressBytes =
            if addressBytes.Length = 4 then
                let cookie = BitConverter.GetBytes(System.Net.IPAddress.HostToNetworkOrder(int MagicCookie))
                [| for i in 0..3 -> addressBytes.[i] ^^^ cookie.[i] |]
            else
                let xorKey = Array.concat [
                    BitConverter.GetBytes(System.Net.IPAddress.HostToNetworkOrder(int MagicCookie))
                    transactionId
                ]
                [| for i in 0..15 -> addressBytes.[i] ^^^ xorKey.[i] |]

        System.Net.IPEndPoint(System.Net.IPAddress(xorAddressBytes), xorPort)

    let unxorAddress (xorEndpoint: System.Net.IPEndPoint) (transactionId: byte array) =
        xorAddress xorEndpoint.Address xorEndpoint.Port transactionId

    let parseAttribute (data: ReadOnlySpan<byte>) (transactionId: byte array) : Result<StunAttribute * int, WebRtcError> =
        if data.Length < 4 then
            Error (InvalidPacket "STUN attribute too short")
        else
            let attrType = (uint16 data.[0] <<< 8) ||| uint16 data.[1]
            let attrLength = int ((uint16 data.[2] <<< 8) ||| uint16 data.[3])
            let paddedLength = (attrLength + 3) &&& ~~~3

            if data.Length < 4 + attrLength then
                Error (InvalidPacket "STUN attribute length exceeds buffer")
            else
                let value = data.Slice(4, attrLength)
                let attr =
                    match LanguagePrimitives.EnumOfValue<uint16, StunAttributeType> attrType with
                    | StunAttributeType.Username ->
                        Username (Encoding.UTF8.GetString(value))
                    | StunAttributeType.MessageIntegrity ->
                        MessageIntegrity (value.ToArray())
                    | StunAttributeType.Fingerprint ->
                        let fp =
                            (uint32 value.[0] <<< 24) |||
                            (uint32 value.[1] <<< 16) |||
                            (uint32 value.[2] <<< 8) |||
                            uint32 value.[3]
                        Fingerprint fp
                    | StunAttributeType.Priority ->
                        let p =
                            (uint32 value.[0] <<< 24) |||
                            (uint32 value.[1] <<< 16) |||
                            (uint32 value.[2] <<< 8) |||
                            uint32 value.[3]
                        Priority p
                    | StunAttributeType.IceControlled ->
                        let v =
                            (uint64 value.[0] <<< 56) |||
                            (uint64 value.[1] <<< 48) |||
                            (uint64 value.[2] <<< 40) |||
                            (uint64 value.[3] <<< 32) |||
                            (uint64 value.[4] <<< 24) |||
                            (uint64 value.[5] <<< 16) |||
                            (uint64 value.[6] <<< 8) |||
                            uint64 value.[7]
                        IceControlled v
                    | StunAttributeType.IceControlling ->
                        let v =
                            (uint64 value.[0] <<< 56) |||
                            (uint64 value.[1] <<< 48) |||
                            (uint64 value.[2] <<< 40) |||
                            (uint64 value.[3] <<< 32) |||
                            (uint64 value.[4] <<< 24) |||
                            (uint64 value.[5] <<< 16) |||
                            (uint64 value.[6] <<< 8) |||
                            uint64 value.[7]
                        IceControlling v
                    | StunAttributeType.UseCandidate ->
                        UseCandidate
                    | StunAttributeType.XorMappedAddress ->
                        let family = value.[1]
                        let port = int ((uint16 value.[2] <<< 8) ||| uint16 value.[3])
                        let addressBytes =
                            if family = 1uy then value.Slice(4, 4).ToArray()
                            else value.Slice(4, 16).ToArray()
                        let xorEndpoint = System.Net.IPEndPoint(System.Net.IPAddress(addressBytes), port)
                        XorMappedAddress (unxorAddress xorEndpoint transactionId)
                    | StunAttributeType.MappedAddress ->
                        let family = value.[1]
                        let port = int ((uint16 value.[2] <<< 8) ||| uint16 value.[3])
                        let addressBytes =
                            if family = 1uy then value.Slice(4, 4).ToArray()
                            else value.Slice(4, 16).ToArray()
                        MappedAddress (System.Net.IPEndPoint(System.Net.IPAddress(addressBytes), port))
                    | StunAttributeType.Software ->
                        Software (Encoding.UTF8.GetString(value))
                    | StunAttributeType.ErrorCode ->
                        let errorClass = int (value.[2] &&& 0x07uy)
                        let errorNumber = int value.[3]
                        let code = errorClass * 100 + errorNumber
                        let reason = if value.Length > 4 then Encoding.UTF8.GetString(value.Slice(4)) else ""
                        ErrorCode (code, reason)
                    | _ ->
                        UnknownAttribute (attrType, value.ToArray())

                Ok (attr, 4 + paddedLength)

    let parse (data: ReadOnlySpan<byte>) : Result<StunMessage, WebRtcError> =
        if data.Length < HeaderSize then
            Error (InvalidPacket "STUN message too short")
        else
            let msgType = (uint16 data.[0] <<< 8) ||| uint16 data.[1]
            let msgLength = int ((uint16 data.[2] <<< 8) ||| uint16 data.[3])

            if data.Length < HeaderSize + msgLength then
                Error (InvalidPacket "STUN message length exceeds buffer")
            else
                let transactionId = data.Slice(8, 12).ToArray()

                let mutable offset = HeaderSize
                let mutable attrs: StunAttribute list = []
                let mutable error: WebRtcError option = None

                while offset < HeaderSize + msgLength && error.IsNone do
                    match parseAttribute (data.Slice(offset)) transactionId with
                    | Error e -> error <- Some e
                    | Ok (attr, consumed) ->
                        attrs <- attr :: attrs
                        offset <- offset + consumed

                match error with
                | Some e -> Error e
                | None ->
                    Ok {
                        MessageType = LanguagePrimitives.EnumOfValue msgType
                        TransactionId = transactionId
                        Attributes = List.rev attrs
                    }

    let inline private writeAttrHeader (buffer: Span<byte>) (attrType: StunAttributeType) (length: int) =
        let t = uint16 attrType
        buffer.[0] <- byte (t >>> 8)
        buffer.[1] <- byte t
        buffer.[2] <- byte (length >>> 8)
        buffer.[3] <- byte length

    let serializeAttribute (attr: StunAttribute) (transactionId: byte array) (buffer: Span<byte>) : int =
        match attr with
        | XorMappedAddress endpoint ->
            let xorEndpoint = xorAddress endpoint.Address endpoint.Port transactionId
            let addressBytes = xorEndpoint.Address.GetAddressBytes()
            let isIPv4 = addressBytes.Length = 4
            let length = if isIPv4 then 8 else 20
            writeAttrHeader buffer StunAttributeType.XorMappedAddress length
            buffer.[4] <- 0uy
            buffer.[5] <- if isIPv4 then 1uy else 2uy
            let xorPort = xorEndpoint.Port
            buffer.[6] <- byte (xorPort >>> 8)
            buffer.[7] <- byte xorPort
            addressBytes.CopyTo(buffer.Slice(8))
            4 + ((length + 3) &&& ~~~3)

        | MappedAddress endpoint ->
            let addressBytes = endpoint.Address.GetAddressBytes()
            let isIPv4 = addressBytes.Length = 4
            let length = if isIPv4 then 8 else 20
            writeAttrHeader buffer StunAttributeType.MappedAddress length
            buffer.[4] <- 0uy
            buffer.[5] <- if isIPv4 then 1uy else 2uy
            buffer.[6] <- byte (endpoint.Port >>> 8)
            buffer.[7] <- byte endpoint.Port
            addressBytes.CopyTo(buffer.Slice(8))
            4 + ((length + 3) &&& ~~~3)

        | Username value ->
            let bytes = Encoding.UTF8.GetBytes(value)
            writeAttrHeader buffer StunAttributeType.Username bytes.Length
            bytes.CopyTo(buffer.Slice(4))
            let paddedLen = (bytes.Length + 3) &&& ~~~3
            for i in bytes.Length .. paddedLen - 1 do
                buffer.[4 + i] <- 0uy
            4 + paddedLen

        | MessageIntegrity value ->
            writeAttrHeader buffer StunAttributeType.MessageIntegrity 20
            value.AsSpan().CopyTo(buffer.Slice(4))
            24

        | Fingerprint value ->
            writeAttrHeader buffer StunAttributeType.Fingerprint 4
            buffer.[4] <- byte (value >>> 24)
            buffer.[5] <- byte (value >>> 16)
            buffer.[6] <- byte (value >>> 8)
            buffer.[7] <- byte value
            8

        | Software value ->
            let bytes = Encoding.UTF8.GetBytes(value)
            writeAttrHeader buffer StunAttributeType.Software bytes.Length
            bytes.CopyTo(buffer.Slice(4))
            let paddedLen = (bytes.Length + 3) &&& ~~~3
            for i in bytes.Length .. paddedLen - 1 do
                buffer.[4 + i] <- 0uy
            4 + paddedLen

        | Priority value ->
            writeAttrHeader buffer StunAttributeType.Priority 4
            buffer.[4] <- byte (value >>> 24)
            buffer.[5] <- byte (value >>> 16)
            buffer.[6] <- byte (value >>> 8)
            buffer.[7] <- byte value
            8

        | IceControlled value ->
            writeAttrHeader buffer StunAttributeType.IceControlled 8
            buffer.[4] <- byte (value >>> 56)
            buffer.[5] <- byte (value >>> 48)
            buffer.[6] <- byte (value >>> 40)
            buffer.[7] <- byte (value >>> 32)
            buffer.[8] <- byte (value >>> 24)
            buffer.[9] <- byte (value >>> 16)
            buffer.[10] <- byte (value >>> 8)
            buffer.[11] <- byte value
            12

        | IceControlling value ->
            writeAttrHeader buffer StunAttributeType.IceControlling 8
            buffer.[4] <- byte (value >>> 56)
            buffer.[5] <- byte (value >>> 48)
            buffer.[6] <- byte (value >>> 40)
            buffer.[7] <- byte (value >>> 32)
            buffer.[8] <- byte (value >>> 24)
            buffer.[9] <- byte (value >>> 16)
            buffer.[10] <- byte (value >>> 8)
            buffer.[11] <- byte value
            12

        | UseCandidate ->
            writeAttrHeader buffer StunAttributeType.UseCandidate 0
            4

        | ErrorCode (code, reason) ->
            let reasonBytes = Encoding.UTF8.GetBytes(reason)
            let length = 4 + reasonBytes.Length
            writeAttrHeader buffer StunAttributeType.ErrorCode length
            buffer.[4] <- 0uy
            buffer.[5] <- 0uy
            buffer.[6] <- byte (code / 100)
            buffer.[7] <- byte (code % 100)
            reasonBytes.CopyTo(buffer.Slice(8))
            let paddedLen = (length + 3) &&& ~~~3
            for i in length .. paddedLen - 1 do
                buffer.[4 + i] <- 0uy
            4 + paddedLen

        | UnknownAttribute (attrType, value) ->
            buffer.[0] <- byte (attrType >>> 8)
            buffer.[1] <- byte attrType
            buffer.[2] <- byte (value.Length >>> 8)
            buffer.[3] <- byte value.Length
            value.CopyTo(buffer.Slice(4))
            let paddedLen = (value.Length + 3) &&& ~~~3
            for i in value.Length .. paddedLen - 1 do
                buffer.[4 + i] <- 0uy
            4 + paddedLen

    let serialize (msg: StunMessage) (password: string option) (buffer: Span<byte>) : int =
        let msgType = uint16 msg.MessageType
        buffer.[0] <- byte (msgType >>> 8)
        buffer.[1] <- byte msgType

        buffer.[4] <- byte (MagicCookie >>> 24)
        buffer.[5] <- byte (MagicCookie >>> 16)
        buffer.[6] <- byte (MagicCookie >>> 8)
        buffer.[7] <- byte MagicCookie

        msg.TransactionId.CopyTo(buffer.Slice(8))

        let mutable offset = HeaderSize
        for attr in msg.Attributes do
            let consumed = serializeAttribute attr msg.TransactionId (buffer.Slice(offset))
            offset <- offset + consumed

        match password with
        | Some pwd ->
            buffer.[2] <- byte ((offset - HeaderSize + 24) >>> 8)
            buffer.[3] <- byte (offset - HeaderSize + 24)

            use hmac = new HMACSHA1(Encoding.UTF8.GetBytes(pwd))
            let hash = hmac.ComputeHash(buffer.Slice(0, offset).ToArray())

            let miAttr = MessageIntegrity hash
            let consumed = serializeAttribute miAttr msg.TransactionId (buffer.Slice(offset))
            offset <- offset + consumed

            buffer.[2] <- byte ((offset - HeaderSize + 8) >>> 8)
            buffer.[3] <- byte (offset - HeaderSize + 8)

            let crc = Crc32.ComputeCrc32(buffer.Slice(0, offset)) ^^^ 0x5354554Eu
            let fpAttr = Fingerprint crc
            let consumed = serializeAttribute fpAttr msg.TransactionId (buffer.Slice(offset))
            offset <- offset + consumed

        | None -> ()

        buffer.[2] <- byte ((offset - HeaderSize) >>> 8)
        buffer.[3] <- byte (offset - HeaderSize)

        offset

    let getUsername (msg: StunMessage) =
        msg.Attributes
        |> List.tryPick (function Username u -> Some u | _ -> None)

    let verifyIntegrity (msg: StunMessage) (data: ReadOnlySpan<byte>) (password: string) : bool =
        match msg.Attributes |> List.tryPick (function MessageIntegrity m -> Some m | _ -> None) with
        | None -> false
        | Some expectedHmac ->
            // Find MESSAGE-INTEGRITY attribute offset by scanning raw data
            // MESSAGE-INTEGRITY type is 0x0008
            let miOffset =
                let msgLength = int ((uint16 data.[2] <<< 8) ||| uint16 data.[3])
                let mutable offset = HeaderSize
                let mutable found = -1
                while offset < HeaderSize + msgLength && found < 0 do
                    let attrType = (uint16 data.[offset] <<< 8) ||| uint16 data.[offset + 1]
                    let attrLength = int ((uint16 data.[offset + 2] <<< 8) ||| uint16 data.[offset + 3])
                    let paddedLength = (attrLength + 3) &&& ~~~3
                    if attrType = uint16 StunAttributeType.MessageIntegrity then
                        found <- offset
                    else
                        offset <- offset + 4 + paddedLength
                found

            if miOffset < 0 then false
            else
                let tempBuffer = Array.zeroCreate<byte> data.Length
                data.CopyTo(tempBuffer.AsSpan())

                let newLen = miOffset - HeaderSize + 24
                tempBuffer.[2] <- byte (newLen >>> 8)
                tempBuffer.[3] <- byte newLen

                use hmac = new HMACSHA1(Encoding.UTF8.GetBytes(password))
                let hash = hmac.ComputeHash(tempBuffer, 0, miOffset)

                hash.AsSpan().SequenceEqual(expectedHmac.AsSpan())
