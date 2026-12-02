module Rbt.WebRtc.Tests.GccVectors

open Xunit
open Rbt.WebRtc.Congestion

[<Fact>]
let ``GccVectors`` () =
    let check (name: string) (cond: bool) = Assert.True(cond, name)
    let kPacketCount = 25
    let kPacketSizeBytes = 1200


    // libwebrtc PacketTimeGenerator: initial_clock + time_between_packets * i
    let times (initialClock: float) (between: float) =
        [ for i in 0 .. kPacketCount - 1 -> initialClock + between * float i ]

    /// Run a vector: feed all 25 packets (packet 0 is the baseline, deltas start at
    /// packet 1 — matching the unittest's count=1 start), return the final detector
    /// state and whether it ever left Normal.
    let runVector (sendBetween: float) (recvBetween: float) (size: int) =
        let est = GccEstimator()
        let sendTimes = times 123456789.0 sendBetween
        let recvTimes = times 987654321.0 recvBetween
        let mutable everChanged = false
        for i in 0 .. kPacketCount - 1 do
            est.OnAcked [ { SendMs = sendTimes.[i]; ArrivalMs = recvTimes.[i]; SizeBytes = size } ] |> ignore
            if i >= 1 && est.Usage <> Normal then everChanged <- true
        est.Usage, everChanged

    printfn "libwebrtc TrendlineEstimator vectors:"

    // Normal: 20ms send, 20ms recv -> stays Normal.
    let normalState, normalChanged = runVector 20.0 20.0 kPacketSizeBytes
    check "Normal: ends Normal" (normalState = Normal)
    check "Normal: never leaves Normal" (not normalChanged)

    // Overusing: 20ms send, 1.1*20=22ms recv -> Overusing.
    let overState, _ = runVector 20.0 (1.1 * 20.0) kPacketSizeBytes
    check "Overusing: ends Overusing" (overState = Overusing)

    // Underusing: 20ms send, 0.85*20=17ms recv -> Underusing.
    let underState, _ = runVector 20.0 (0.85 * 20.0) kPacketSizeBytes
    check "Underusing: ends Underusing" (underState = Underusing)

    // IncludesSmallPacketsByDefault: same as Overusing but 100-byte packets.
    let smallState, _ = runVector 20.0 (1.1 * 20.0) 100
    check "SmallPackets: ends Overusing" (smallState = Overusing)
