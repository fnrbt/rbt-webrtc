namespace Rbt.WebRtc.Rtp

/// Minimal H.264 RTP depacketizer (RFC 6184).
/// Reassembles NALUs from RTP packets, outputs Annex B byte stream.
type H264Depacketizer() =
    let mutable currentTimestamp = 0u
    let mutable frameBuffer = System.Collections.Generic.List<byte>()
    let mutable lastSeqNum = 0us
    let mutable fuStarted = false

    static let startCode = [| 0uy; 0uy; 0uy; 1uy |]

    /// Handle an RTP packet. Returns Some(annexB data) when a complete frame (access unit) is ready.
    member _.HandlePacket(payload: byte array, seqNum: uint16, timestamp: uint32, marker: bool) : byte array option =
        if payload.Length < 1 then None
        else

        let naluType = int (payload.[0] &&& 0x1Fuy)

        // New timestamp = new frame. If we have accumulated data, the previous frame is complete.
        let prevFrame =
            if timestamp <> currentTimestamp && frameBuffer.Count > 0 then
                let data = frameBuffer.ToArray()
                frameBuffer.Clear()
                Some data
            else None

        currentTimestamp <- timestamp
        lastSeqNum <- seqNum

        match naluType with
        | t when t >= 1 && t <= 23 ->
            // Single NALU packet — prepend start code
            frameBuffer.AddRange(startCode)
            frameBuffer.AddRange(payload)

        | 24 -> // STAP-A: multiple NALUs aggregated
            let mutable off = 1
            while off + 2 <= payload.Length do
                let naluSize = (int payload.[off] <<< 8) ||| int payload.[off + 1]
                off <- off + 2
                if off + naluSize <= payload.Length then
                    frameBuffer.AddRange(startCode)
                    frameBuffer.AddRange(payload.[off..off + naluSize - 1])
                    off <- off + naluSize
                else
                    off <- payload.Length

        | 28 -> // FU-A: fragmented NALU
            if payload.Length < 2 then ()
            else
                let fuHeader = payload.[1]
                let startBit = (fuHeader &&& 0x80uy) <> 0uy
                let endBit = (fuHeader &&& 0x40uy) <> 0uy
                let naluType = fuHeader &&& 0x1Fuy
                if startBit then
                    fuStarted <- true
                    frameBuffer.AddRange(startCode)
                    // Reconstruct NALU header: forbidden_zero_bit + NRI from FU indicator + type from FU header
                    let naluHeader = (payload.[0] &&& 0xE0uy) ||| naluType
                    frameBuffer.Add(naluHeader)
                    frameBuffer.AddRange(payload.[2..])
                elif fuStarted then
                    frameBuffer.AddRange(payload.[2..])
                if endBit then fuStarted <- false
        | _ -> () // Other types (29=FU-B, etc.) — skip

        // If marker bit is set, frame is complete
        if marker && frameBuffer.Count > 0 then
            let data = frameBuffer.ToArray()
            frameBuffer.Clear()
            Some data
        else
            // Return previous frame if we had one from timestamp change
            match prevFrame with
            | Some d when d.Length > 0 -> Some d
            | _ -> None

    member _.Reset() =
        currentTimestamp <- 0u
        frameBuffer.Clear()
        fuStarted <- false
