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
