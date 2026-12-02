module Rbt.WebRtc.Tests.TwccRoundtrip

open Xunit
open Rbt.WebRtc.Rtp

[<Fact>]
let ``TwccRoundtrip`` () =
    let check (name: string) (cond: bool) = Assert.True(cond, name)
    let refTicks = 256L * 100L   // 100 * 64ms
    let deltas = [ 4; 8; 4; 12; 4 ]   // 250µs ticks per packet (cumulative)
    let buf = Twcc.buildSmallDeltaRun 1u 0xABCDu 1000us refTicks 7uy deltas

    match Twcc.parse (System.ReadOnlySpan(buf)) with
    | Ok fb ->
        check "baseSeq" (fb.BaseSeq = 1000us)
        check "statusCount" (fb.StatusCount = 5)
        check "fbCount" (fb.FeedbackPacketCount = 7uy)
        check "all 5 received" (List.length fb.Arrivals = 5)
        // arrivals are cumulative: ref + (4,12,16,28,32)
        let expected =
            let mutable c = 0L
            [ for d in deltas -> c <- c + int64 d; refTicks + c ]
        let gotTicks = fb.Arrivals |> List.map snd
        check "cumulative arrival ticks" (gotTicks = expected)
        check "seqs contiguous from base" (fb.Arrivals |> List.map fst = [1000us;1001us;1002us;1003us;1004us])
        // inter-arrival deltas recover the input deltas
        let interArr = List.pairwise gotTicks |> List.map (fun (a,b) -> int (b - a))
        check "inter-arrival deltas" (interArr = [8;4;12;4])
    | Error e -> check (sprintf "parse ok (got %s)" e) false
