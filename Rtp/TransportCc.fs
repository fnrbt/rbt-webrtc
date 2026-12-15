namespace Rbt.WebRtc.Rtp

open System
open Rbt.WebRtc

/// Transport-Wide Congestion Control feedback (RTCP PT=205, FMT=15) per
/// draft-holmer-rmcat-transport-wide-cc-extensions-01. The receiver reports the
/// arrival time of each transport-wide sequence number the sender tagged; the
/// sender (us) turns those into a bandwidth estimate.
///
/// All times are in 250µs "ticks" (the wire unit for deltas). The reference
/// time field is in 64ms units = 256 ticks.
type TwccFeedback = {
    BaseSeq: uint16
    ReferenceTicks: int64
    FeedbackPacketCount: byte
    /// (transport seq, arrival time in ticks) for RECEIVED packets only.
    Arrivals: (uint16 * int64) list
    /// Total packets covered by this feedback (received + lost).
    StatusCount: int
}

module Twcc =
    [<Literal>]
    let StatusNotReceived = 0
    [<Literal>]
    let StatusSmallDelta = 1
    [<Literal>]
    let StatusLargeDelta = 2

    let private refUnitTicks = 256L   // 64ms in 250µs ticks

    /// Parse the FCI (the RTCP payload after the 4-byte header):
    /// senderSSRC(4) mediaSSRC(4) baseSeq(2) statusCount(2) refTime(3) fbCount(1),
    /// then packet-status chunks, then receive deltas.
    let parse (data: ReadOnlySpan<byte>) : Result<TwccFeedback, string> =
        if data.Length < 16 then Error "TWCC feedback too short"
        else
            let baseSeq = (uint16 data.[8] <<< 8) ||| uint16 data.[9]
            let statusCount = (int data.[10] <<< 8) ||| int data.[11]
            // 24-bit signed reference time, in 64ms units.
            let refRaw = (int data.[12] <<< 16) ||| (int data.[13] <<< 8) ||| int data.[14]
            let refSigned = if refRaw &&& 0x800000 <> 0 then refRaw - 0x1000000 else refRaw
            let fbCount = data.[15]
            let refTicks = int64 refSigned * refUnitTicks

            // Read packet-status chunks until statusCount symbols are classified.
            let statuses = ResizeArray<int>(statusCount)
            let mutable off = 16
            while statuses.Count < statusCount && off + 2 <= data.Length do
                let chunk = (int data.[off] <<< 8) ||| int data.[off + 1]
                off <- off + 2
                if chunk &&& 0x8000 = 0 then
                    // Run-length chunk: [0][sym:2][run:13]
                    let sym = (chunk >>> 13) &&& 0x3
                    let run = chunk &&& 0x1FFF
                    for _ in 1 .. run do
                        if statuses.Count < statusCount then statuses.Add sym
                elif chunk &&& 0x4000 <> 0 then
                    // Status-vector, 2-bit symbols: [1][1][s0..s6]
                    for i in 0 .. 6 do
                        if statuses.Count < statusCount then
                            statuses.Add ((chunk >>> (12 - i * 2)) &&& 0x3)
                else
                    // Status-vector, 1-bit symbols: [1][0][s0..s13]
                    for i in 0 .. 13 do
                        if statuses.Count < statusCount then
                            statuses.Add ((chunk >>> (13 - i)) &&& 0x1)

            // Read receive deltas (small=1 byte unsigned, large=2 bytes signed,
            // each in 250µs ticks), accumulating relative to the reference time.
            let arrivals = ResizeArray<uint16 * int64>()
            let mutable cum = 0L
            let mutable seq = baseSeq
            let mutable ok = true
            for sym in statuses do
                if sym = StatusSmallDelta then
                    if off + 1 <= data.Length then
                        cum <- cum + int64 data.[off]
                        off <- off + 1
                        arrivals.Add(seq, refTicks + cum)
                    else ok <- false
                elif sym = StatusLargeDelta then
                    if off + 2 <= data.Length then
                        let d = int16 ((int data.[off] <<< 8) ||| int data.[off + 1])
                        off <- off + 2
                        cum <- cum + int64 d
                        arrivals.Add(seq, refTicks + cum)
                    else ok <- false
                seq <- seq + 1us
            if ok then
                Ok { BaseSeq = baseSeq
                     ReferenceTicks = refTicks
                     FeedbackPacketCount = fbCount
                     StatusCount = statusCount
                     Arrivals = List.ofSeq arrivals }
            else Error "TWCC receive-delta underrun"

    /// Build a feedback packet for a contiguous run of received packets, each
    /// with a small (1-byte) delta. Used for tests; the SFU only parses.
    let buildSmallDeltaRun (senderSsrc: uint32) (mediaSsrc: uint32) (baseSeq: uint16)
                           (refTicks: int64) (fbCount: byte) (deltas: int list) : byte[] =
        let n = List.length deltas
        let refUnits = int (refTicks / refUnitTicks)
        let header =
            [| byte (senderSsrc >>> 24); byte (senderSsrc >>> 16); byte (senderSsrc >>> 8); byte senderSsrc
               byte (mediaSsrc >>> 24); byte (mediaSsrc >>> 16); byte (mediaSsrc >>> 8); byte mediaSsrc
               byte (int baseSeq >>> 8); byte baseSeq
               byte (n >>> 8); byte n
               byte (refUnits >>> 16); byte (refUnits >>> 8); byte refUnits
               fbCount |]
        // One run-length chunk: [0][sym=01][run=n]
        let chunk = (StatusSmallDelta <<< 13) ||| (n &&& 0x1FFF)
        let chunkBytes = [| byte (chunk >>> 8); byte chunk |]
        let deltaBytes = deltas |> List.map byte |> List.toArray
        Array.concat [ header; chunkBytes; deltaBytes ]

    /// Serialize the TWCC FCI payload (after the 4-byte RTCP header) per
    /// draft-holmer-rmcat-transport-wide-cc-extensions-01.
    let serializeFci (senderSsrc: Ssrc) (mediaSsrc: Ssrc) (fb: TwccFeedback) (buffer: Span<byte>) : int =
        let arrivalMap = System.Collections.Generic.Dictionary<uint16, int64>()
        for (seq, ticks) in fb.Arrivals do
            arrivalMap.[seq] <- ticks

        let statusCount = max 0 fb.StatusCount
        let statuses = ResizeArray<int>(statusCount)
        let deltaBytes = ResizeArray<byte>(statusCount)
        let mutable prevTicks = fb.ReferenceTicks

        for i in 0 .. statusCount - 1 do
            let seq = fb.BaseSeq + uint16 i
            match arrivalMap.TryGetValue(seq) with
            | true, ticks ->
                let delta = ticks - prevTicks
                if delta >= 0L && delta <= 255L then
                    statuses.Add(StatusSmallDelta)
                    deltaBytes.Add(byte delta)
                    prevTicks <- ticks
                elif delta >= -32768L && delta <= 32767L then
                    statuses.Add(StatusLargeDelta)
                    let d16 = int16 delta
                    deltaBytes.Add(byte (int d16 >>> 8))
                    deltaBytes.Add(byte d16)
                    prevTicks <- ticks
                else
                    // Clamp extreme delta to 16-bit signed range and advance prevTicks accordingly
                    let clamped = max -32768L (min 32767L delta)
                    statuses.Add(StatusLargeDelta)
                    let d16 = int16 clamped
                    deltaBytes.Add(byte (int d16 >>> 8))
                    deltaBytes.Add(byte d16)
                    prevTicks <- prevTicks + clamped
            | false, _ ->
                statuses.Add(StatusNotReceived)

        let chunks = ResizeArray<uint16>()
        let mutable idx = 0
        while idx < statuses.Count do
            let sym = statuses.[idx]
            let mutable run = 1
            while idx + run < statuses.Count && statuses.[idx + run] = sym && run < 0x1FFF do
                run <- run + 1
            if run >= 7 || idx + run = statuses.Count && run >= 2 && sym = StatusNotReceived then
                chunks.Add(uint16 ((sym <<< 13) ||| (run &&& 0x1FFF)))
                idx <- idx + run
            else
                // 2-bit status vector chunk: [1][1][s0..s6]
                let mutable chunk = 0xC000
                for j in 0 .. 6 do
                    let s = if idx + j < statuses.Count then statuses.[idx + j] else 0
                    chunk <- chunk ||| (s <<< (12 - j * 2))
                chunks.Add(uint16 chunk)
                idx <- idx + min 7 (statuses.Count - idx)

        let sVal = senderSsrc.Value
        let mVal = mediaSsrc.Value
        buffer.[0] <- byte (sVal >>> 24)
        buffer.[1] <- byte (sVal >>> 16)
        buffer.[2] <- byte (sVal >>> 8)
        buffer.[3] <- byte sVal
        buffer.[4] <- byte (mVal >>> 24)
        buffer.[5] <- byte (mVal >>> 16)
        buffer.[6] <- byte (mVal >>> 8)
        buffer.[7] <- byte mVal
        buffer.[8] <- byte (fb.BaseSeq >>> 8)
        buffer.[9] <- byte fb.BaseSeq
        buffer.[10] <- byte (statusCount >>> 8)
        buffer.[11] <- byte statusCount

        let refUnits = int (fb.ReferenceTicks / refUnitTicks)
        buffer.[12] <- byte (refUnits >>> 16)
        buffer.[13] <- byte (refUnits >>> 8)
        buffer.[14] <- byte refUnits
        buffer.[15] <- fb.FeedbackPacketCount

        let mutable off = 16
        for c in chunks do
            buffer.[off] <- byte (c >>> 8)
            buffer.[off + 1] <- byte c
            off <- off + 2
        for b in deltaBytes do
            buffer.[off] <- b
            off <- off + 1
        off

    /// Serialize a complete RTCP TWCC feedback packet (PT=205, FMT=15), padded
    /// to a 32-bit word boundary per RFC 3550.
    let serialize (senderSsrc: Ssrc) (mediaSsrc: Ssrc) (fb: TwccFeedback) (buffer: Span<byte>) : int =
        let fciLen = serializeFci senderSsrc mediaSsrc fb (buffer.Slice(4))
        let unpadded = 4 + fciLen
        let padLen = (4 - (unpadded % 4)) % 4
        let totalLen = unpadded + padLen
        if padLen > 0 then
            for i in unpadded .. totalLen - 2 do
                buffer.[i] <- 0uy
            buffer.[totalLen - 1] <- byte padLen
            buffer.[0] <- 0xAFuy // V=2, P=1, FMT=15
        else
            buffer.[0] <- 0x8Fuy // V=2, P=0, FMT=15
        buffer.[1] <- 205uy // TransportFeedback
        let wordsMinusOne = (totalLen / 4) - 1
        buffer.[2] <- byte (wordsMinusOne >>> 8)
        buffer.[3] <- byte wordsMinusOne
        totalLen
