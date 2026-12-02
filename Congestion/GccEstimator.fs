namespace Rbt.WebRtc.Congestion

open System.Collections.Generic

/// Delay-based congestion estimate signal.
type BandwidthUsage =
    | Normal
    | Underusing
    | Overusing

/// One acknowledged packet, as reconstructed from TWCC feedback: when we sent it
/// and when the receiver got it (both in ms; only deltas matter, the clocks can
/// differ), plus its size.
type AckedPacket = {
    SendMs: float
    ArrivalMs: float
    SizeBytes: int
}

/// Google Congestion Control delay-based estimator: a trendline slope estimator
/// feeding an overuse detector with an adaptive threshold, driving an AIMD rate
/// controller — following libwebrtc (trendline_estimator / overuse_detector /
/// aimd_rate_control) with its published constants. Combined with a loss-based
/// controller; the bitrate estimate is the minimum of the two.
///
/// Deliberately a plain object fed `(sendMs, arrivalMs, size)` samples so it can
/// be exercised by a synthetic-trace harness with no network involved.
type GccEstimator(?startBitrateBps: float) =
    // --- trendline constants (libwebrtc trendline_estimator.cc) ---
    let smoothingCoef = 0.9
    let thresholdGain = 4.0
    let windowSize = 20
    let maxNumDeltas = 60.0
    // --- adaptive threshold (overuse_detector.cc) ---
    let kUp = 0.0087
    let kDown = 0.039
    let overusingTimeThresholdMs = 10.0
    let maxAdaptOffsetMs = 15.0
    // --- AIMD ---
    let decreaseFactor = 0.85
    let minBitrate = 50_000.0
    let maxBitrate = 8_000_000.0

    // Serializes the mutable estimator state: TWCC reports for one peer can be
    // dispatched on overlapping thread-pool threads (HandleSrtcp is async), and
    // concurrent Add/RemoveAt/iterate over `points` is a data race that yields a
    // torn read → NullReferenceException in regressionSlope.
    let sync = obj ()

    // trendline state
    let points = List<float * float>()        // (arrivalRelMs, smoothedDelay)
    let mutable accumulatedDelay = 0.0
    let mutable smoothedDelay = 0.0
    let mutable firstArrivalMs = nan
    let mutable prevSendMs = nan
    let mutable prevArrivalMs = nan
    let mutable numDeltas = 0

    // overuse-detector state
    let mutable threshold = 12.5
    let mutable lastUpdateMs = -1.0   // -1 sentinel, matching libwebrtc
    let mutable prevTrend = 0.0
    let mutable timeOverUsing = -1.0
    let mutable overuseCounter = 0
    let mutable hypothesis = Normal

    // rate-control state. Start optimistic: with no congestion the estimate
    // stays high (so we forward high layers), and only real overuse pulls it
    // down. This is the pragmatic stand-in for active BWE probing.
    let mutable rate = defaultArg startBitrateBps 2_500_000.0
    let mutable lastRateMs = -1.0
    // throughput measurement: acked bytes in a sliding window
    let recvHistory = Queue<float * int>()    // (arrivalMs, bytes)

    let regressionSlope () =
        // Least-squares slope of smoothedDelay vs arrival time over the window.
        let n = float points.Count
        if n < 2.0 then 0.0
        else
            let mutable sx, sy = 0.0, 0.0
            for (x, y) in points do sx <- sx + x; sy <- sy + y
            let mx, my = sx / n, sy / n
            let mutable num, den = 0.0, 0.0
            for (x, y) in points do
                num <- num + (x - mx) * (y - my)
                den <- den + (x - mx) * (x - mx)
            if den = 0.0 then 0.0 else num / den

    // Port of libwebrtc TrendlineEstimator::UpdateThreshold.
    let updateThreshold (modifiedTrend: float) (nowMs: float) =
        if lastUpdateMs < 0.0 then lastUpdateMs <- nowMs
        if abs modifiedTrend > threshold + maxAdaptOffsetMs then
            // Don't adapt to big latency spikes (e.g. a sudden capacity drop).
            lastUpdateMs <- nowMs
        else
            let k = if abs modifiedTrend < threshold then kDown else kUp
            let dt = min (nowMs - lastUpdateMs) 100.0
            threshold <- threshold + k * (abs modifiedTrend - threshold) * dt
            threshold <- max 6.0 (min 600.0 threshold)
            lastUpdateMs <- nowMs

    // Port of libwebrtc TrendlineEstimator::Detect. Mutates `hypothesis`.
    // `tsDelta` is the send-time delta; `nowMs` is the arrival time. Note that
    // in the over-threshold-but-unconfirmed case the hypothesis is HELD (not
    // reset), exactly as libwebrtc.
    let detect (trend: float) (tsDelta: float) (nowMs: float) =
        if numDeltas < 2 then
            hypothesis <- Normal
        else
            let modifiedTrend = (min (float numDeltas) maxNumDeltas) * trend * thresholdGain
            if modifiedTrend > threshold then
                if timeOverUsing < 0.0 then
                    // Assume we've been over-using half the time since last sample.
                    timeOverUsing <- tsDelta / 2.0
                else
                    timeOverUsing <- timeOverUsing + tsDelta
                overuseCounter <- overuseCounter + 1
                if timeOverUsing > overusingTimeThresholdMs && overuseCounter > 1 then
                    if trend >= prevTrend then
                        timeOverUsing <- 0.0
                        overuseCounter <- 0
                        hypothesis <- Overusing
            elif modifiedTrend < -threshold then
                timeOverUsing <- -1.0
                overuseCounter <- 0
                hypothesis <- Underusing
            else
                timeOverUsing <- -1.0
                overuseCounter <- 0
                hypothesis <- Normal
            prevTrend <- trend
            updateThreshold modifiedTrend nowMs

    let throughputBps (nowMs: float) =
        // Sum acked bytes within the last 500ms window.
        while recvHistory.Count > 0 && nowMs - fst (recvHistory.Peek()) > 500.0 do
            recvHistory.Dequeue() |> ignore
        if recvHistory.Count < 2 then rate
        else
            let bytes = recvHistory |> Seq.sumBy snd
            let span = nowMs - fst (Seq.head recvHistory)
            if span <= 0.0 then rate else float bytes * 8.0 / (span / 1000.0)

    let applyRateControl (usage: BandwidthUsage) (nowMs: float) =
        match usage with
        | Overusing ->
            // Back off to a fraction of what's actually getting through.
            rate <- decreaseFactor * throughputBps nowMs
        | Normal ->
            // Time-based multiplicative increase (~1.08/sec). Deliberately NOT
            // capped by current throughput, so the estimate can rise above what
            // we're currently sending and justify an upswitch; overuse detection
            // is what bounds it.
            let dt = if lastRateMs < 0.0 then 0.0 else min (nowMs - lastRateMs) 1000.0
            rate <- rate * (1.08 ** (dt / 1000.0))
        | Underusing -> ()   // hold
        lastRateMs <- nowMs
        rate <- max minBitrate (min maxBitrate rate)

    /// Feed acknowledged packets (in send order) from one TWCC feedback report
    /// and return the updated bitrate estimate (bps).
    member _.OnAcked(packets: AckedPacket list) : float =
      lock sync (fun () ->
        for p in packets do
            // throughput accounting
            recvHistory.Enqueue(p.ArrivalMs, p.SizeBytes)
            if System.Double.IsNaN firstArrivalMs then firstArrivalMs <- p.ArrivalMs

            if not (System.Double.IsNaN prevSendMs) then
                let sendDelta = p.SendMs - prevSendMs
                let recvDelta = p.ArrivalMs - prevArrivalMs
                let delta = recvDelta - sendDelta
                numDeltas <- min (numDeltas + 1) 1000
                accumulatedDelay <- accumulatedDelay + delta
                smoothedDelay <- smoothingCoef * smoothedDelay + (1.0 - smoothingCoef) * accumulatedDelay
                points.Add(p.ArrivalMs - firstArrivalMs, smoothedDelay)
                while points.Count > windowSize do points.RemoveAt(0)

                // Detect runs every update (libwebrtc): trend defaults to the last
                // value until the window is full, which lets the adaptive threshold
                // settle to its floor before a real slope appears.
                let trend = if points.Count = windowSize then regressionSlope () else prevTrend
                detect trend sendDelta p.ArrivalMs
                applyRateControl hypothesis p.ArrivalMs

            prevSendMs <- p.SendMs
            prevArrivalMs <- p.ArrivalMs
        rate)

    /// Apply a loss-based adjustment (RFC: >10% loss decrease, <2% increase).
    /// The estimate is the min of delay-based and loss-based.
    member _.OnLoss(fractionLost: float) : float =
      lock sync (fun () ->
        if fractionLost > 0.1 then
            rate <- rate * (1.0 - 0.5 * fractionLost)
        elif fractionLost < 0.02 then
            rate <- rate * 1.05
        rate <- max minBitrate (min maxBitrate rate)
        rate)

    member _.Bitrate = rate
    member _.Usage = hypothesis
    member _.Threshold = threshold
