namespace Rbt.WebRtc

open System

[<Struct>]
type Ssrc = Ssrc of uint32
    with
    member this.Value = let (Ssrc v) = this in v
    static member Create(value: uint32) = Ssrc value
    static member FromBytes(bytes: ReadOnlySpan<byte>) =
        let value =
            (uint32 bytes.[0] <<< 24) |||
            (uint32 bytes.[1] <<< 16) |||
            (uint32 bytes.[2] <<< 8) |||
            uint32 bytes.[3]
        Ssrc value

[<Struct>]
type PayloadType = PayloadType of byte
    with
    member this.Value = let (PayloadType v) = this in v
    static member Create(value: byte) = PayloadType value

type MediaKind =
    | Audio
    | Video
    | Application

type Codec =
    | VP8
    | VP9
    | H264
    | Opus
    | Unknown of int

module Codec =
    let fromPayloadType (pt: int) =
        match pt with
        | 96 | 97 -> VP8
        | 98 | 99 -> VP9
        | 100 | 101 | 102 -> H264
        | 111 -> Opus
        | n -> Unknown n

    let toPayloadType = function
        | VP8 -> 96
        | VP9 -> 98
        | H264 -> 100
        | Opus -> 111
        | Unknown n -> n

type IceCredentials = {
    Ufrag: string
    Pwd: string
}

type DtlsFingerprint = {
    Algorithm: string
    Value: string
}

type DtlsRole =
    | Active
    | Passive
    | ActPass

type TransportParameters = {
    Ice: IceCredentials
    Fingerprint: DtlsFingerprint
    DtlsRole: DtlsRole
}

/// Errors surfaced by the WebRTC protocol layers (parsing, crypto, transport).
type WebRtcError =
    | InvalidPacket of string
    | CryptoError of string
    | TransportError of string
    | SignalingError of string
    | InvalidState of string

module Result =
    let inline mapError f = function
        | Ok x -> Ok x
        | Error e -> Error (f e)

    let inline bind f = function
        | Ok x -> f x
        | Error e -> Error e

    let inline map f = function
        | Ok x -> Ok (f x)
        | Error e -> Error e

    let inline defaultValue def = function
        | Ok x -> x
        | Error _ -> def

    let isOk = function Ok _ -> true | Error _ -> false
    let isError = function Ok _ -> false | Error _ -> true
