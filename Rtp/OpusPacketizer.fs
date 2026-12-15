namespace Rbt.WebRtc.Rtp

open System
open Rbt.WebRtc

/// RFC 7587 Opus RTP packetizer: wraps single Opus frames in RTP packets
/// using the mandatory 48 kHz RTP clock rate.
module OpusPacketizer =
    [<Literal>]
    let ClockRate = 48000

    [<Literal>]
    let DefaultFrameSamples = 960u // 20 ms at 48 kHz

    /// Infer the per-frame sample count (at 48 kHz) from a single-frame Opus
    /// TOC byte per RFC 6716 §3.1 (code = 0). Returns None if empty or multi-frame.
    let tryFrameSamplesFromToc (opusFrame: byte array) : uint32 option =
        if isNull opusFrame || opusFrame.Length = 0 then None
        else
            let toc = opusFrame.[0]
            let code = int (toc &&& 0x03uy)
            if code <> 0 then None
            else
                let cfg = int ((toc &&& 0xF8uy) >>> 3)
                match cfg with
                | 16 | 20 | 24 | 28 -> Some 120u
                | 17 | 21 | 25 | 29 -> Some 240u
                | 0 | 4 | 8 | 12 | 14 | 18 | 22 | 26 | 30 -> Some 480u
                | 1 | 5 | 9 | 13 | 15 | 19 | 23 | 27 | 31 -> Some 960u
                | 2 | 6 | 10 -> Some 1920u
                | 3 | 7 | 11 -> Some 2880u
                | _ -> None

    /// Build a single RFC 7587 Opus RTP packet.
    let createPacket
        (pt: PayloadType)
        (ssrc: Ssrc)
        (seq: uint16)
        (timestamp: uint32)
        (marker: bool)
        (twccExtId: int option)
        (opusFrame: byte array)
        : RtpPacket =
        if isNull opusFrame || opusFrame.Length = 0 then
            invalidArg (nameof opusFrame) "Opus frame cannot be empty"
        RtpPacket.create pt ssrc seq timestamp marker twccExtId opusFrame

/// Stateful RFC 7587 Opus RTP packetizer advancing sequence number and 48 kHz
/// RTP timestamp on each encoded frame.
type OpusPacketizer
    (
        ?payloadType: PayloadType,
        ?ssrc: Ssrc,
        ?initialSeq: uint16,
        ?initialTimestamp: uint32,
        ?defaultFrameSamples: uint32
    ) =
    let ptVal = defaultArg payloadType (PayloadType.Create 111uy)
    let ssrcVal = defaultArg ssrc (Ssrc.Create 0u)
    let defaultSamples = defaultArg defaultFrameSamples OpusPacketizer.DefaultFrameSamples
    let mutable seq = defaultArg initialSeq 0us
    let mutable ts = defaultArg initialTimestamp 0u

    member _.SequenceNumber = seq
    member _.Timestamp = ts
    member _.DefaultFrameSamples = defaultSamples

    /// Packetize one Opus frame into an `RtpPacket`, advancing `SequenceNumber`
    /// by 1 and `Timestamp` by `frameSamples` (48 kHz clock; defaults to TOC
    /// duration if single-frame or `DefaultFrameSamples`).
    member _.Packetize
        (
            opusFrame: byte array,
            ?frameSamples: uint32,
            ?marker: bool,
            ?twccExtId: int
        ) : RtpPacket =
        let m = defaultArg marker false
        let pkt = OpusPacketizer.createPacket ptVal ssrcVal seq ts m twccExtId opusFrame
        let inc =
            match frameSamples with
            | Some s -> s
            | None ->
                OpusPacketizer.tryFrameSamplesFromToc opusFrame
                |> Option.defaultValue defaultSamples
        seq <- seq + 1us
        ts <- ts + inc
        pkt
