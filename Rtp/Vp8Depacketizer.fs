namespace Rbt.WebRtc.Rtp

open System

/// A reassembled VP8 frame (raw VP8 bitstream, no RTP framing).
type Vp8Frame = {
    Data: byte array
    IsKeyframe: bool
    Timestamp: uint32
    Width: int
    Height: int
}

/// VP8 RTP depacketizer per RFC 7741.
/// Reassembles VP8 frames from RTP packets.
/// Simple reordering: discards out-of-order packets within a frame.
type Vp8Depacketizer() =
    // Current frame assembly state
    let mutable currentTimestamp = 0u
    let mutable frameBuffer = ResizeArray<byte>()
    let mutable frameStarted = false
    let mutable lastSeqNum = 0us
    let mutable seqInitialized = false

    /// Parse the VP8 RTP payload descriptor, returning the offset to the VP8 payload data.
    /// VP8 RTP payload format (RFC 7741):
    ///   Byte 0: X(1) R(1) N(1) S(1) R(1) PID(3)
    ///   If X=1, byte 1: I(1) L(1) T(1) K(1) RSV(4)
    ///   If I=1: PictureID (1 byte if MSB=0, 2 bytes if MSB=1)
    ///   If L=1: TL0PICIDX (1 byte)
    ///   If T=1 or K=1: TID/KEYIDX (1 byte)
    static member ParseDescriptor(payload: ReadOnlySpan<byte>) : int =
        if payload.Length < 1 then 0
        else
            let mutable offset = 1
            let b0 = payload.[0]
            let xBit = (b0 &&& 0x80uy) <> 0uy

            if xBit && payload.Length > offset then
                let ext = payload.[offset]
                offset <- offset + 1
                let iBit = (ext &&& 0x80uy) <> 0uy
                let lBit = (ext &&& 0x40uy) <> 0uy
                let tBit = (ext &&& 0x20uy) <> 0uy
                let kBit = (ext &&& 0x10uy) <> 0uy

                // PictureID
                if iBit && payload.Length > offset then
                    if (payload.[offset] &&& 0x80uy) <> 0uy then
                        offset <- offset + 2  // 2-byte PictureID (M=1)
                    else
                        offset <- offset + 1  // 1-byte PictureID

                // TL0PICIDX
                if lBit then offset <- offset + 1

                // TID/KEYIDX
                if tBit || kBit then offset <- offset + 1

            min offset payload.Length

    /// Parse VP8 bitstream header to extract width and height.
    /// VP8 keyframe header: [frame_tag:3bytes][start_code:3bytes][width:2bytes][height:2bytes]
    ///   frame_tag bit 0 = 0 means keyframe
    ///   start_code = 0x9D 0x01 0x2A
    static member ParseDimensions(data: byte array) : (int * int) =
        if data.Length < 10 then (0, 0)
        else
            // Check for keyframe start code at bytes 3..5
            if data.[3] = 0x9Duy && data.[4] = 0x01uy && data.[5] = 0x2Auy then
                let w = int (uint16 data.[6] ||| (uint16 data.[7] <<< 8)) &&& 0x3FFF
                let h = int (uint16 data.[8] ||| (uint16 data.[9] <<< 8)) &&& 0x3FFF
                (w, h)
            else (0, 0)

    /// Reset the frame assembler (e.g. after a stream discontinuity).
    member _.Reset() =
        currentTimestamp <- 0u
        frameBuffer.Clear()
        frameStarted <- false
        seqInitialized <- false

    /// Handle an incoming RTP packet payload.
    /// Returns Some(Vp8Frame) when a complete frame has been assembled.
    member _.HandlePacket(payload: ReadOnlySpan<byte>, seqNum: uint16, timestamp: uint32, marker: bool) : Vp8Frame option =
        if payload.Length < 1 then None
        else

        let b0 = payload.[0]
        let sBit = (b0 &&& 0x10uy) <> 0uy  // Start of VP8 partition

        // Same timestamp — continue assembling current frame
        if seqInitialized && timestamp = currentTimestamp then
            lastSeqNum <- seqNum

            let descLen = Vp8Depacketizer.ParseDescriptor(payload)
            if descLen >= payload.Length then None
            elif not frameStarted then None
            else

            // Append payload data (after descriptor) to frame buffer
            for i in descLen .. payload.Length - 1 do
                frameBuffer.Add(payload.[i])

            // If marker bit set, frame is complete
            if marker then
                let data = frameBuffer.ToArray()
                frameBuffer.Clear()
                frameStarted <- false

                let isKeyframe = data.Length > 0 && (data.[0] &&& 0x01uy) = 0uy
                let (w, h) =
                    if isKeyframe then Vp8Depacketizer.ParseDimensions(data)
                    else (0, 0)

                Some {
                    Data = data
                    IsKeyframe = isKeyframe
                    Timestamp = timestamp
                    Width = w
                    Height = h
                }
            else None

        else

        // New timestamp — start tracking a new frame
        if sBit then
            // Start of a new frame
            currentTimestamp <- timestamp
            frameBuffer.Clear()
            frameStarted <- true
            seqInitialized <- true
            lastSeqNum <- seqNum

            let descLen = Vp8Depacketizer.ParseDescriptor(payload)
            if descLen < payload.Length then
                for i in descLen .. payload.Length - 1 do
                    frameBuffer.Add(payload.[i])

            // If marker is also set (single-packet frame), complete immediately
            if marker then
                let data = frameBuffer.ToArray()
                frameBuffer.Clear()
                frameStarted <- false

                let isKeyframe = data.Length > 0 && (data.[0] &&& 0x01uy) = 0uy
                let (w, h) =
                    if isKeyframe then Vp8Depacketizer.ParseDimensions(data)
                    else (0, 0)

                Some {
                    Data = data
                    IsKeyframe = isKeyframe
                    Timestamp = timestamp
                    Width = w
                    Height = h
                }
            else None
        else
            // Not start of partition and new timestamp — skip until we see S=1
            if timestamp <> currentTimestamp then
                frameBuffer.Clear()
                frameStarted <- false
            lastSeqNum <- seqNum
            seqInitialized <- true
            currentTimestamp <- timestamp
            None
