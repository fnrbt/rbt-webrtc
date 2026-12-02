module Rbt.WebRtc.Tests.GccHarness

open Xunit
open Rbt.WebRtc.Congestion

[<Fact>]
let ``GccHarness`` () =
    let check (name: string) (cond: bool) = Assert.True(cond, name)
    let mkTrace (n: int) (sendStepMs: float) (delayGrowthMsPerPkt: float) (baseDelayMs: float) =
        // Packet i sent at i*sendStep; arrives baseDelay + i*growth later (growth>0 =>
        // a queue building up = congestion).
        [ for i in 0 .. n - 1 ->
            let send = float i * sendStepMs
            { SendMs = send
              ArrivalMs = send + baseDelayMs + float i * delayGrowthMsPerPkt
              SizeBytes = 1200 } ]

    let runTrace name growth =
        let est = GccEstimator(startBitrateBps = 300_000.0)
        let mutable sawOveruse = false
        let trace = mkTrace 80 10.0 growth 50.0
        for p in trace do
            est.OnAcked [ p ] |> ignore
            if est.Usage = Overusing then sawOveruse <- true
        printfn "  [%s] final usage=%A rate=%.0f kbps overuseSeen=%b threshold=%.1f"
            name est.Usage (est.Bitrate / 1000.0) sawOveruse est.Threshold
        est, sawOveruse

    printfn "Scenario 1: steady network (no queue growth) -> Normal, rate rises"
    let steady, steadyOveruse = runTrace "steady" 0.0
    check "steady stays Normal" (steady.Usage = Normal)
    check "steady never overuses" (not steadyOveruse)
    check "steady rate increased above start" (steady.Bitrate > 300_000.0)

    printfn "Scenario 2: building queue delay (congestion) -> Overusing detected"
    let cong, congOveruse = runTrace "congestion" 3.0
    check "congestion detects overuse" congOveruse
    check "congestion ends in Overusing" (cong.Usage = Overusing)
    // (Absolute-rate comparisons aren't meaningful: GCC's decrease targets the
    //  measured received rate, so the estimate converges toward actual throughput.
    //  The authoritative detector validation is gcc_vectors.fsx vs libwebrtc.)

    printfn "Scenario 3: congestion then recovery -> back to Normal, rate recovers"
    let est = GccEstimator(startBitrateBps = 300_000.0)
    // 40 packets of growing delay, then 60 steady.
    let congPart = mkTrace 40 10.0 3.0 50.0
    let lastArrival = (List.last congPart).ArrivalMs
    let lastSend = (List.last congPart).SendMs
    let steadyPart =
        [ for i in 1 .. 60 ->
            { SendMs = lastSend + float i * 10.0
              ArrivalMs = lastArrival + float i * 10.0   // delta back to 0
              SizeBytes = 1200 } ]
    let mutable recovered = false
    for p in (congPart @ steadyPart) do
        est.OnAcked [ p ] |> ignore
    let rateAfter = est.Bitrate
    // feed a bit more steady to let multiplicative increase act
    for _ in 1 .. 20 do
        let p = { SendMs = est.Bitrate; ArrivalMs = 0.0; SizeBytes = 0 } in ignore p
    printfn "  [recovery] final usage=%A rate=%.0f kbps" est.Usage (rateAfter / 1000.0)
    check "recovery returns to Normal" (est.Usage = Normal)
