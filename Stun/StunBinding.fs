namespace Rbt.WebRtc.Stun

open System
open System.Net
open Rbt.WebRtc
open Rbt.WebRtc.Rtp

type IceRole =
    | Controlling
    | Controlled

type StunBindingRequest = {
    TransactionId: byte array
    Username: string option
    Priority: uint32 option
    IceRole: (IceRole * uint64) option
    UseCandidate: bool
}

type StunBindingResponse = {
    TransactionId: byte array
    XorMappedAddress: IPEndPoint
    Software: string option
}

type StunBindingError = {
    TransactionId: byte array
    ErrorCode: int
    ErrorReason: string
}

module StunBinding =
    let parseRequest (msg: StunMessage) : Result<StunBindingRequest, WebRtcError> =
        if msg.MessageType <> StunMessageType.BindingRequest then
            Error (InvalidPacket "Not a binding request")
        else
            let username =
                msg.Attributes
                |> List.tryPick (function Username u -> Some u | _ -> None)

            let priority =
                msg.Attributes
                |> List.tryPick (function Priority p -> Some p | _ -> None)

            let iceRole =
                msg.Attributes
                |> List.tryPick (function
                    | IceControlling v -> Some (Controlling, v)
                    | IceControlled v -> Some (Controlled, v)
                    | _ -> None)

            let useCandidate =
                msg.Attributes
                |> List.exists (function UseCandidate -> true | _ -> false)

            Ok {
                TransactionId = msg.TransactionId
                Username = username
                Priority = priority
                IceRole = iceRole
                UseCandidate = useCandidate
            }

    let createSuccessResponse
        (transactionId: byte array)
        (remoteEndpoint: IPEndPoint)
        (software: string option)
        : StunMessage =
        let attrs = [
            XorMappedAddress remoteEndpoint
            match software with
            | Some s -> Software s
            | None -> ()
        ]
        {
            MessageType = StunMessageType.BindingResponse
            TransactionId = transactionId
            Attributes = attrs
        }

    let createErrorResponse
        (transactionId: byte array)
        (errorCode: int)
        (reason: string)
        : StunMessage =
        {
            MessageType = StunMessageType.BindingErrorResponse
            TransactionId = transactionId
            Attributes = [ ErrorCode (errorCode, reason) ]
        }

    let serializeResponse
        (response: StunMessage)
        (password: string)
        (buffer: Span<byte>)
        : int =
        StunMessage.serialize response (Some password) buffer

type IceLiteHandler = {
    LocalUfrag: string
    LocalPwd: string
    Software: string
}

module IceLiteHandler =
    let create ufrag pwd =
        {
            LocalUfrag = ufrag
            LocalPwd = pwd
            Software = "SFU/1.0"
        }

    let generateCredentials () =
        let random = Random()
        let chars = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
        let ufrag = String([| for _ in 1..8 -> chars.[random.Next(chars.Length)] |])
        let pwd = String([| for _ in 1..24 -> chars.[random.Next(chars.Length)] |])
        create ufrag pwd

    let handleBindingRequest
        (handler: IceLiteHandler)
        (data: ReadOnlySpan<byte>)
        (remoteEndpoint: IPEndPoint)
        : Result<byte array, WebRtcError> =

        match StunMessage.parse data with
        | Error e -> Error e
        | Ok msg ->
            match StunBinding.parseRequest msg with
            | Error e -> Error e
            | Ok request ->
                match request.Username with
                | None ->
                    let errorResponse =
                        StunBinding.createErrorResponse
                            request.TransactionId
                            400
                            "Bad Request"
                    let buffer = Array.zeroCreate<byte> 256
                    let len = StunMessage.serialize errorResponse None (buffer.AsSpan())
                    Ok (buffer.[..len-1])

                | Some username ->
                    let parts = username.Split(':')
                    if parts.Length < 2 || parts.[0] <> handler.LocalUfrag then
                        let errorResponse =
                            StunBinding.createErrorResponse
                                request.TransactionId
                                401
                                "Unauthorized"
                        let buffer = Array.zeroCreate<byte> 256
                        let len = StunMessage.serialize errorResponse None (buffer.AsSpan())
                        Ok (buffer.[..len-1])
                    else
                        if not (StunMessage.verifyIntegrity msg data handler.LocalPwd) then
                            let errorResponse =
                                StunBinding.createErrorResponse
                                    request.TransactionId
                                    401
                                    "Unauthorized"
                            let buffer = Array.zeroCreate<byte> 256
                            let len = StunMessage.serialize errorResponse None (buffer.AsSpan())
                            Ok (buffer.[..len-1])
                        else
                            let successResponse =
                                StunBinding.createSuccessResponse
                                    request.TransactionId
                                    remoteEndpoint
                                    (Some handler.Software)

                            let buffer = Array.zeroCreate<byte> 256
                            let len = StunBinding.serializeResponse successResponse handler.LocalPwd (buffer.AsSpan())
                            Ok (buffer.[..len-1])

    let extractRemoteUfrag (request: StunBindingRequest) : string option =
        request.Username
        |> Option.bind (fun u ->
            let parts = u.Split(':')
            if parts.Length >= 2 then Some parts.[1] else None)
