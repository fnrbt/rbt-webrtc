module Rbt.WebRtc.Tests.SrtcpRoundtrip

open Xunit
open System
open Rbt.WebRtc
open Rbt.WebRtc.Rtp
open Rbt.WebRtc.Dtls
open Rbt.WebRtc.Srtp

[<Fact>]
let ``SrtcpRoundtrip`` () =
    let check (name: string) (cond: bool) = Assert.True(cond, name)
    let rnd = Random(1234)
    let bytes n = let a = Array.zeroCreate<byte> n in rnd.NextBytes a; a

    let keys : DtlsKeys = {
        Profile = 0x0001
        ClientWriteKey = bytes 16
        ServerWriteKey = bytes 16
        ClientWriteSalt = bytes 14
        ServerWriteSalt = bytes 14
    }

    let serverCtx = SrtpContext.create keys true
    let clientCtx = SrtpContext.create keys false

    let pli = Pli { SenderSsrc = Ssrc.Create 1u; MediaSsrc = Ssrc.Create 0xDEADBEEFu }


    // 1. server encrypts, client decrypts
    let buf = Array.zeroCreate<byte> 1500
    let len = SrtcpPacket.encrypt serverCtx [ pli ] (buf.AsMemory())
    check "encrypt produced bytes" (len > 0)
    check "E-flag set on index word" ((buf.[len - 14] &&& 0x80uy) <> 0uy)
    check "ciphertext differs from plaintext SSRC bytes" (buf.[8] <> byte (0xDEu))  // media ssrc high byte was encrypted

    match SrtcpPacket.decrypt clientCtx ((buf.[..len-1]).AsMemory()) with
    | Ok [ Pli p ] ->
        check "recovered SenderSsrc" (p.SenderSsrc.Value = 1u)
        check "recovered MediaSsrc" (p.MediaSsrc.Value = 0xDEADBEEFu)
    | Ok other -> check (sprintf "decrypt parsed to single PLI (got %A)" other) false
    | Error e -> check (sprintf "decrypt succeeded (got error %A)" e) false

    // 2. tamper detection: flip a byte in the ciphertext, auth must fail
    let len2 = SrtcpPacket.encrypt serverCtx [ pli ] (buf.AsMemory())
    buf.[10] <- buf.[10] ^^^ 0xFFuy
    match SrtcpPacket.decrypt clientCtx ((buf.[..len2-1]).AsMemory()) with
    | Error _ -> check "tampered packet rejected" true
    | Ok _ -> check "tampered packet rejected" false

    // 3. index increments per packet
    check "SRTCP index advanced" (serverCtx.SendSrtcpIndex >= 2u)
