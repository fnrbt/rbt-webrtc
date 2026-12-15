module Rbt.WebRtc.Tests.RembRoundtrip

open Xunit
open System
open Rbt.WebRtc
open Rbt.WebRtc.Rtp
open Rbt.WebRtc.Dtls
open Rbt.WebRtc.Srtp

[<Fact>]
let ``RembRoundtrip`` () =
    let check (name: string) (cond: bool) = Assert.True(cond, name)
    let rnd = Random(99)
    let bytes n = let a = Array.zeroCreate<byte> n in rnd.NextBytes a; a
    let keys : DtlsKeys = {
        Profile = 0x0001
        ClientWriteKey = bytes 16; ServerWriteKey = bytes 16
        ClientWriteSalt = bytes 14; ServerWriteSalt = bytes 14 }

    let serverCtx = SrtpContext.create keys true
    let clientCtx = SrtpContext.create keys false


    let remb = Remb {
        SenderSsrc = Ssrc.Create 1u
        Bitrate = 2_500_000UL
        Ssrcs = [ Ssrc.Create 0x11111111u; Ssrc.Create 0x22222222u ] }

    // 1. raw serialize byte-layout checks
    let raw = Array.zeroCreate<byte> 64
    let n =
        match remb with
        | Remb r -> RtcpPacket.serializeRemb r (raw.AsSpan())
        | _ -> 0
    check "serialized length = 28 (20 + 2*4)" (n = 28)
    check "FMT=15 in byte0" ((raw.[0] &&& 0x1Fuy) = 15uy)
    check "PT=206 (PSFB)" (raw.[1] = 206uy)
    check "REMB identifier present" (raw.[12]=0x52uy && raw.[13]=0x45uy && raw.[14]=0x4Duy && raw.[15]=0x42uy)
    check "numSSRC=2" (raw.[16] = 2uy)

    // 2. SRTCP round-trip
    let buf = Array.zeroCreate<byte> 1500
    let len = SrtcpPacket.encrypt serverCtx [ remb ] (buf.AsMemory())
    check "encrypt produced bytes" (len > 0)
    match SrtcpPacket.decrypt clientCtx ((buf.[..len-1]).AsMemory()) with
    | Ok [ Remb r ] ->
        check "recovered bitrate = 2.5Mbps" (r.Bitrate = 2_500_000UL)
        check "recovered 2 ssrcs" (List.length r.Ssrcs = 2)
        check "recovered ssrc[0]" (r.Ssrcs.[0].Value = 0x11111111u)
        check "recovered ssrc[1]" (r.Ssrcs.[1].Value = 0x22222222u)
    | Ok other -> check (sprintf "decrypt parsed to single REMB (got %A)" other) false
    | Error e -> check (sprintf "decrypt ok (got error %A)" e) false
