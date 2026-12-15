namespace Rbt.WebRtc.Rtp

open System
open Rbt.WebRtc

/// RFC 6184 H.264 RTP packetizer: splits Annex-B byte streams into NAL units,
/// emits single-NAL packets, aggregates consecutive small NALs into STAP-A,
/// and fragments oversized NALs using FU-A with Marker set on the final packet
/// of the access unit.
module H264Packetizer =
    [<Literal>]
    let DefaultMtu = 1100

    /// Split an Annex-B byte stream (3-byte or 4-byte start codes) into raw NAL units.
    let splitNals (data: byte array) : byte array list =
        if isNull data || data.Length = 0 then []
        else
            let n = data.Length
            let starts = ResizeArray<int>()
            let mutable k = 0
            while k + 2 < n do
                if data.[k] = 0uy && data.[k + 1] = 0uy && data.[k + 2] = 1uy then
                    starts.Add(k + 3)
                    k <- k + 3
                else
                    k <- k + 1

            let res = ResizeArray<byte array>(starts.Count)
            for idx in 0 .. starts.Count - 1 do
                let s = starts.[idx]
                let e =
                    if idx + 1 < starts.Count then
                        let mutable cut = starts.[idx + 1] - 3
                        if cut - 1 >= s && data.[cut - 1] = 0uy then
                            cut <- cut - 1
                        cut
                    else
                        n
                if e > s then
                    res.Add(data.[s .. e - 1])
            List.ofSeq res

    let private buildStapA (nals: byte array list) : byte array =
        let totalLen = 1 + (nals |> List.sumBy (fun nal -> 2 + nal.Length))
        let buf = Array.zeroCreate<byte> totalLen
        let mutable fBit = 0uy
        let mutable maxNri = 0uy
        for nal in nals do
            fBit <- fBit ||| (nal.[0] &&& 0x80uy)
            let nri = nal.[0] &&& 0x60uy
            if nri > maxNri then maxNri <- nri
        buf.[0] <- fBit ||| maxNri ||| 24uy
        let mutable off = 1
        for nal in nals do
            let len = nal.Length
            buf.[off] <- byte (len >>> 8)
            buf.[off + 1] <- byte len
            Array.blit nal 0 buf (off + 2) len
            off <- off + 2 + len
        buf

    let private fragmentFuA (mtu: int) (nal: byte array) (out: ResizeArray<byte array>) =
        let nalHeader = nal.[0]
        let fuIndicator = (nalHeader &&& 0xE0uy) ||| 28uy
        let nalType = nalHeader &&& 0x1Fuy
        let chunk = mtu - 2
        let mutable off = 1
        while off < nal.Length do
            let len = min chunk (nal.Length - off)
            let isFirst = off = 1
            let isLast = off + len >= nal.Length
            let fuHeader =
                (if isFirst then 0x80uy else 0uy) |||
                (if isLast then 0x40uy else 0uy) |||
                nalType
            let p = Array.zeroCreate<byte> (2 + len)
            p.[0] <- fuIndicator
            p.[1] <- fuHeader
            Array.blit nal off p 2 len
            out.Add(p)
            off <- off + len

    /// Packetize an Annex-B access unit into ordered `(payload, marker)` pairs.
    /// Small consecutive NALs that fit within `mtu` are aggregated into STAP-A;
    /// single NALs <= `mtu` are emitted directly; larger NALs use FU-A.
    let packetizePayloads (mtu: int) (annexB: byte array) : (byte array * bool) list =
        if mtu < 4 then invalidArg (nameof mtu) "MTU must be at least 4 bytes"
        let nals = splitNals annexB |> List.filter (fun n -> n.Length > 0)
        if List.isEmpty nals then []
        else
            let pkts = ResizeArray<byte array>()
            let batch = ResizeArray<byte array>()
            let mutable batchBytes = 1

            let flushBatch () =
                if batch.Count = 1 then
                    pkts.Add(batch.[0])
                elif batch.Count > 1 then
                    pkts.Add(buildStapA (List.ofSeq batch))
                batch.Clear()
                batchBytes <- 1

            for nal in nals do
                if nal.Length > mtu then
                    flushBatch ()
                    fragmentFuA mtu nal pkts
                else
                    // Can we fit this NAL into a STAP-A with the pending batch?
                    // Note: a single NAL alone only needs nal.Length bytes; STAP-A needs
                    // 1 + sum(2 + n.Length). When batch is empty, buffer it if STAP-A
                    // could still accommodate another NAL; if not, emit it immediately.
                    if batch.Count = 0 then
                        if 1 + 2 + nal.Length <= mtu then
                            batch.Add(nal)
                            batchBytes <- 1 + 2 + nal.Length
                        else
                            pkts.Add(nal)
                    elif batchBytes + 2 + nal.Length <= mtu then
                        batch.Add(nal)
                        batchBytes <- batchBytes + 2 + nal.Length
                    else
                        flushBatch ()
                        if 1 + 2 + nal.Length <= mtu then
                            batch.Add(nal)
                            batchBytes <- 1 + 2 + nal.Length
                        else
                            pkts.Add(nal)

            flushBatch ()
            let count = pkts.Count
            [ for i in 0 .. count - 1 -> pkts.[i], (i = count - 1) ]

    /// Build an RtpPacket from a packetized H.264 payload.
    let buildRtpPacket
        (pt: PayloadType)
        (ssrc: Ssrc)
        (seq: uint16)
        (timestamp: uint32)
        (marker: bool)
        (twccExtId: int option)
        (payload: byte array)
        : RtpPacket =
        RtpPacket.create pt ssrc seq timestamp marker twccExtId payload

/// Stateful H.264 RTP packetizer tracking sequence number and default MTU/PT/SSRC.
type H264Packetizer(?mtu: int, ?payloadType: PayloadType, ?ssrc: Ssrc, ?initialSeq: uint16) =
    let mtuVal = defaultArg mtu H264Packetizer.DefaultMtu
    let ptVal = defaultArg payloadType (PayloadType.Create 100uy)
    let ssrcVal = defaultArg ssrc (Ssrc.Create 0u)
    let mutable seq = defaultArg initialSeq 0us

    do
        if mtuVal < 4 then invalidArg "mtu" "MTU must be at least 4 bytes"

    member _.Mtu = mtuVal
    member _.SequenceNumber = seq

    /// Packetize an Annex-B access unit into raw `(payload, marker)` pairs.
    member _.PacketizePayloads(annexB: byte array) : (byte array * bool) list =
        H264Packetizer.packetizePayloads mtuVal annexB

    /// Packetize an Annex-B access unit into full `RtpPacket` values, advancing
    /// the packetizer's 16-bit sequence number.
    member _.Packetize(annexB: byte array, timestamp: uint32, ?twccExtId: int) : RtpPacket list =
        [
            for (payload, marker) in H264Packetizer.packetizePayloads mtuVal annexB do
                let pkt = H264Packetizer.buildRtpPacket ptVal ssrcVal seq timestamp marker twccExtId payload
                seq <- seq + 1us
                yield pkt
        ]
