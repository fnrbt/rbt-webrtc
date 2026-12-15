namespace Rbt.WebRtc.Rtp

open System
open Rbt.WebRtc
open Rbt.WebRtc.Rtp

type RtcpCompoundPacket = {
    Packets: RtcpPacket list
    Raw: ReadOnlyMemory<byte>
}

module RtcpParser =
    let parse (data: ReadOnlyMemory<byte>) : Result<RtcpCompoundPacket, WebRtcError> =
        RtcpPacket.parse data
        |> Result.map (fun packets ->
            {
                Packets = packets
                Raw = data
            })

    let getSenderReports (compound: RtcpCompoundPacket) =
        compound.Packets
        |> List.choose (function SR sr -> Some sr | _ -> None)

    let getReceiverReports (compound: RtcpCompoundPacket) =
        compound.Packets
        |> List.choose (function RR rr -> Some rr | _ -> None)

    let getNacks (compound: RtcpCompoundPacket) =
        compound.Packets
        |> List.choose (function Nack n -> Some n | _ -> None)

    let getPlis (compound: RtcpCompoundPacket) =
        compound.Packets
        |> List.choose (function Pli p -> Some p | _ -> None)

    let getFirs (compound: RtcpCompoundPacket) =
        compound.Packets
        |> List.choose (function Fir f -> Some f | _ -> None)

    let getTwccs (compound: RtcpCompoundPacket) =
        compound.Packets
        |> List.choose (function Twcc t -> Some t | _ -> None)

    let getRembs (compound: RtcpCompoundPacket) =
        compound.Packets
        |> List.choose (function Remb r -> Some r | _ -> None)

    let expandNackItems (items: NackItem list) : uint16 list =
        [
            for item in items do
                yield item.PacketId
                for i in 0us .. 15us do
                    if (item.BlpMask &&& (1us <<< int i)) <> 0us then
                        yield item.PacketId + i + 1us
        ]

type RtcpBuilder() =
    let mutable packets: RtcpPacket list = []

    member _.AddPli(senderSsrc: Ssrc, mediaSsrc: Ssrc) =
        packets <- Pli { SenderSsrc = senderSsrc; MediaSsrc = mediaSsrc } :: packets

    member _.AddFir(senderSsrc: Ssrc, mediaSsrc: Ssrc, seqNr: byte) =
        packets <- Fir { SenderSsrc = senderSsrc; Items = [ { Ssrc = mediaSsrc; SeqNr = seqNr } ] } :: packets

    member _.AddReceiverReport(rr: ReceiverReportPacket) =
        packets <- RR rr :: packets

    member _.AddSenderReport(sr: SenderReportPacket) =
        packets <- SR sr :: packets

    member _.AddNack(senderSsrc: Ssrc, mediaSsrc: Ssrc, seqNums: uint16 list) =
        let sorted = seqNums |> List.sort |> List.distinct

        let rec buildItems remaining acc =
            match remaining with
            | [] -> List.rev acc
            | first :: rest ->
                let mutable mask = 0us
                let mutable remaining' = rest
                let mutable lastChecked = first

                for seq in rest do
                    let diff = int seq - int first
                    if diff > 0 && diff <= 16 then
                        mask <- mask ||| (1us <<< (diff - 1))
                        remaining' <- List.filter ((<>) seq) remaining'

                buildItems remaining' ({ PacketId = first; BlpMask = mask } :: acc)

        let items = buildItems sorted []
        packets <- Nack { SenderSsrc = senderSsrc; MediaSsrc = mediaSsrc; Items = items } :: packets

    member _.Build() = List.rev packets

    member _.Serialize(buffer: Span<byte>) : int =
        let mutable offset = 0
        for packet in List.rev packets do
            match packet with
            | SR sr ->
                offset <- offset + RtcpPacket.serializeSenderReport sr (buffer.Slice(offset))
            | RR rr ->
                offset <- offset + RtcpPacket.serializeReceiverReport rr (buffer.Slice(offset))
            | Pli pli ->
                offset <- offset + RtcpPacket.serializePli pli (buffer.Slice(offset))
            | Fir fir ->
                offset <- offset + RtcpPacket.serializeFir fir (buffer.Slice(offset))
            | Nack nack ->
                offset <- offset + RtcpPacket.serializeNack nack (buffer.Slice(offset))
            | Remb remb ->
                offset <- offset + RtcpPacket.serializeRemb remb (buffer.Slice(offset))
            | _ -> ()
        offset

module RtcpFeedback =
    let createPli (localSsrc: Ssrc) (remoteSsrc: Ssrc) : RtcpPacket =
        Pli { SenderSsrc = localSsrc; MediaSsrc = remoteSsrc }

    let createNack (localSsrc: Ssrc) (remoteSsrc: Ssrc) (seqNums: uint16 list) : RtcpPacket =
        let builder = RtcpBuilder()
        builder.AddNack(localSsrc, remoteSsrc, seqNums)
        match builder.Build() with
        | [nack] -> nack
        | _ -> Nack { SenderSsrc = localSsrc; MediaSsrc = remoteSsrc; Items = [] }

    let serializePli (pli: PliPacket) (buffer: Span<byte>) : int =
        RtcpPacket.serializePli pli buffer

    let serializeNack (nack: NackPacket) (buffer: Span<byte>) : int =
        RtcpPacket.serializeNack nack buffer
