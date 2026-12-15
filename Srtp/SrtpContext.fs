namespace Rbt.WebRtc.Srtp

open System
open System.Security.Cryptography
open Rbt.WebRtc
open Rbt.WebRtc.Rtp
open Rbt.WebRtc.Dtls

type SrtpProfile =
    | AesCm128HmacSha1_80
    | AesCm128HmacSha1_32
    | AeadAes128Gcm

type SrtpSessionKeys = {
    EncryptionKey: byte array
    AuthenticationKey: byte array
    SaltKey: byte array
}

type SrtpContext = {
    Profile: SrtpProfile
    SendKeys: SrtpSessionKeys
    ReceiveKeys: SrtpSessionKeys
    SendRtcpKeys: SrtpSessionKeys
    ReceiveRtcpKeys: SrtpSessionKeys
    mutable SendRocBySSrc: Map<uint32, uint32>
    mutable RecvRocBySSrc: Map<uint32, uint32>
    mutable SendSeqBySSrc: Map<uint32, uint16>
    mutable RecvSeqBySSrc: Map<uint32, uint16>
    mutable SendSrtcpIndex: uint32
}

module SrtpKeyDerivation =
    let private labelRtpEncryption = 0x00uy
    let private labelRtpAuthentication = 0x01uy
    let private labelRtpSalt = 0x02uy
    let private labelRtcpEncryption = 0x03uy
    let private labelRtcpAuthentication = 0x04uy
    let private labelRtcpSalt = 0x05uy

    let private deriveKey (masterKey: byte array) (masterSalt: byte array) (label: byte) (length: int) =
        // AES block size is 16 bytes, so x must be 16 bytes
        let x = Array.zeroCreate<byte> 16
        Array.Copy(masterSalt, x, min masterSalt.Length 14)
        x.[7] <- x.[7] ^^^ label

        use aes = Aes.Create()
        aes.Key <- masterKey
        aes.Mode <- CipherMode.ECB
        aes.Padding <- PaddingMode.None

        let result = Array.zeroCreate<byte> length
        let mutable offset = 0

        while offset < length do
            use encryptor = aes.CreateEncryptor()
            let block = encryptor.TransformFinalBlock(x, 0, 16)
            let copyLen = min 16 (length - offset)
            Array.Copy(block, 0, result, offset, copyLen)
            offset <- offset + 16

            // Increment counter (big-endian) over all 16 bytes
            let mutable carry = 1
            for i in 15 .. -1 .. 0 do
                if carry > 0 then
                    let sum = int x.[i] + carry
                    x.[i] <- byte sum
                    carry <- sum >>> 8

        result

    let deriveSessionKeys (masterKey: byte array) (masterSalt: byte array) : SrtpSessionKeys =
        {
            EncryptionKey = deriveKey masterKey masterSalt labelRtpEncryption 16
            AuthenticationKey = deriveKey masterKey masterSalt labelRtpAuthentication 20
            SaltKey = deriveKey masterKey masterSalt labelRtpSalt 14
        }

    let deriveSrtcpSessionKeys (masterKey: byte array) (masterSalt: byte array) : SrtpSessionKeys =
        {
            EncryptionKey = deriveKey masterKey masterSalt labelRtcpEncryption 16
            AuthenticationKey = deriveKey masterKey masterSalt labelRtcpAuthentication 20
            SaltKey = deriveKey masterKey masterSalt labelRtcpSalt 14
        }

module SrtpContext =
    let create (dtlsKeys: DtlsKeys) (isServer: bool) : SrtpContext =
        let sendMasterKey, sendMasterSalt, recvMasterKey, recvMasterSalt =
            if isServer then
                dtlsKeys.ServerWriteKey, dtlsKeys.ServerWriteSalt,
                dtlsKeys.ClientWriteKey, dtlsKeys.ClientWriteSalt
            else
                dtlsKeys.ClientWriteKey, dtlsKeys.ClientWriteSalt,
                dtlsKeys.ServerWriteKey, dtlsKeys.ServerWriteSalt

        let profile =
            match dtlsKeys.Profile with
            | 0x0002 -> AesCm128HmacSha1_32
            | 0x0007 -> AeadAes128Gcm
            | _ -> AesCm128HmacSha1_80

        {
            Profile = profile
            SendKeys = SrtpKeyDerivation.deriveSessionKeys sendMasterKey sendMasterSalt
            ReceiveKeys = SrtpKeyDerivation.deriveSessionKeys recvMasterKey recvMasterSalt
            SendRtcpKeys = SrtpKeyDerivation.deriveSrtcpSessionKeys sendMasterKey sendMasterSalt
            ReceiveRtcpKeys = SrtpKeyDerivation.deriveSrtcpSessionKeys recvMasterKey recvMasterSalt
            SendRocBySSrc = Map.empty
            RecvRocBySSrc = Map.empty
            SendSeqBySSrc = Map.empty
            RecvSeqBySSrc = Map.empty
            SendSrtcpIndex = 0u
        }

    let private generateIv (salt: byte array) (ssrc: uint32) (roc: uint32) (seq: uint16) =
        let iv = Array.zeroCreate<byte> 16

        iv.[4] <- byte (ssrc >>> 24)
        iv.[5] <- byte (ssrc >>> 16)
        iv.[6] <- byte (ssrc >>> 8)
        iv.[7] <- byte ssrc

        iv.[8] <- byte (roc >>> 24)
        iv.[9] <- byte (roc >>> 16)
        iv.[10] <- byte (roc >>> 8)
        iv.[11] <- byte roc

        iv.[12] <- byte (seq >>> 8)
        iv.[13] <- byte seq

        for i in 0 .. salt.Length - 1 do
            iv.[i] <- iv.[i] ^^^ salt.[i]

        iv

    let private aesCmEncrypt (key: byte array) (iv: byte array) (data: Span<byte>) =
        use aes = Aes.Create()
        aes.Key <- key
        aes.Mode <- CipherMode.ECB
        aes.Padding <- PaddingMode.None

        let counter = Array.copy iv
        let mutable offset = 0

        while offset < data.Length do
            use encryptor = aes.CreateEncryptor()
            let keystream = encryptor.TransformFinalBlock(counter, 0, 16)

            let blockLen = min 16 (data.Length - offset)
            for i in 0 .. blockLen - 1 do
                data.[offset + i] <- data.[offset + i] ^^^ keystream.[i]

            offset <- offset + 16

            let mutable carry = 1
            for i in 15 .. -1 .. 0 do
                if carry > 0 then
                    let sum = int counter.[i] + carry
                    counter.[i] <- byte sum
                    carry <- sum >>> 8

    let private computeAuthTag (keys: SrtpSessionKeys) (data: ReadOnlySpan<byte>) (roc: uint32) =
        use hmac = new HMACSHA1(keys.AuthenticationKey)

        let rocBytes = [|
            byte (roc >>> 24)
            byte (roc >>> 16)
            byte (roc >>> 8)
            byte roc
        |]

        let combined = Array.zeroCreate<byte> (data.Length + 4)
        data.CopyTo(combined.AsSpan())
        rocBytes.CopyTo(combined.AsSpan(data.Length))

        let hash = hmac.ComputeHash(combined)
        hash.[..9]

    let encrypt (ctx: SrtpContext) (ssrc: uint32) (seq: uint16) (headerLen: int) (packet: Span<byte>) : int =
        let roc = ctx.SendRocBySSrc |> Map.tryFind ssrc |> Option.defaultValue 0u
        let lastSeq = ctx.SendSeqBySSrc |> Map.tryFind ssrc |> Option.defaultValue 0us

        let newRoc =
            if seq < 0x8000us && lastSeq > 0x8000us then roc + 1u
            else roc

        ctx.SendRocBySSrc <- Map.add ssrc newRoc ctx.SendRocBySSrc
        ctx.SendSeqBySSrc <- Map.add ssrc seq ctx.SendSeqBySSrc

        let iv = generateIv ctx.SendKeys.SaltKey ssrc newRoc seq
        // Only encrypt the payload, not the header or auth tag space
        let payloadEnd = packet.Length - 10
        let payload = packet.Slice(headerLen, payloadEnd - headerLen)
        aesCmEncrypt ctx.SendKeys.EncryptionKey iv payload

        // Compute auth tag over header + encrypted payload (not including auth tag space)
        let authTag = computeAuthTag ctx.SendKeys (packet.Slice(0, payloadEnd).ToArray().AsSpan()) newRoc
        authTag.CopyTo(packet.Slice(payloadEnd))

        packet.Length

    let decrypt (ctx: SrtpContext) (ssrc: uint32) (seq: uint16) (headerLen: int) (packet: Span<byte>) : Result<int, WebRtcError> =
        if packet.Length < headerLen + 10 then
            Error (CryptoError "Packet too short for SRTP")
        else
            let roc = ctx.RecvRocBySSrc |> Map.tryFind ssrc |> Option.defaultValue 0u
            let lastSeq = ctx.RecvSeqBySSrc |> Map.tryFind ssrc |> Option.defaultValue 0us

            let guessedRoc =
                if seq < 0x8000us && lastSeq > 0x8000us then roc + 1u
                elif seq > 0x8000us && lastSeq < 0x8000us && roc > 0u then roc - 1u
                else roc

            let payloadEnd = packet.Length - 10
            let receivedTag = packet.Slice(payloadEnd, 10).ToArray()
            let computedTag = computeAuthTag ctx.ReceiveKeys (packet.Slice(0, payloadEnd).ToArray().AsSpan()) guessedRoc

            if not (receivedTag.AsSpan().SequenceEqual(computedTag.AsSpan())) then
                Error (CryptoError "SRTP authentication failed")
            else
                ctx.RecvRocBySSrc <- Map.add ssrc guessedRoc ctx.RecvRocBySSrc
                ctx.RecvSeqBySSrc <- Map.add ssrc seq ctx.RecvSeqBySSrc

                let iv = generateIv ctx.ReceiveKeys.SaltKey ssrc guessedRoc seq
                let payload = packet.Slice(headerLen, payloadEnd - headerLen)
                aesCmEncrypt ctx.ReceiveKeys.EncryptionKey iv payload

                Ok payloadEnd

    // --- SRTCP (RFC 3711 §3.4 / §4.1.1) ---
    // The SRTCP IV uses the 31-bit SRTCP index in place of the SRTP ROC||SEQ
    // packet index; its low byte aligns to the same position (byte 13).
    let private generateSrtcpIv (salt: byte array) (ssrc: uint32) (index: uint32) =
        let iv = Array.zeroCreate<byte> 16

        iv.[4] <- byte (ssrc >>> 24)
        iv.[5] <- byte (ssrc >>> 16)
        iv.[6] <- byte (ssrc >>> 8)
        iv.[7] <- byte ssrc

        iv.[10] <- byte (index >>> 24)
        iv.[11] <- byte (index >>> 16)
        iv.[12] <- byte (index >>> 8)
        iv.[13] <- byte index

        for i in 0 .. salt.Length - 1 do
            iv.[i] <- iv.[i] ^^^ salt.[i]

        iv

    // SRTCP auth covers the encrypted body plus the E-flag||index word, with
    // no appended ROC (unlike SRTP).
    let private computeSrtcpAuthTag (keys: SrtpSessionKeys) (data: ReadOnlySpan<byte>) =
        use hmac = new HMACSHA1(keys.AuthenticationKey)
        let hash = hmac.ComputeHash(data.ToArray())
        hash.[..9]

    /// Encrypt + authenticate a serialized RTCP compound packet in place.
    /// `buffer` holds `rtcpLen` bytes of plaintext RTCP; returns the full SRTCP
    /// length (rtcp body + 4-byte E||index + 10-byte auth tag).
    let protectRtcp (ctx: SrtpContext) (buffer: Span<byte>) (rtcpLen: int) : int =
        let ssrc =
            (uint32 buffer.[4] <<< 24) |||
            (uint32 buffer.[5] <<< 16) |||
            (uint32 buffer.[6] <<< 8) |||
            uint32 buffer.[7]

        let index = (ctx.SendSrtcpIndex + 1u) &&& 0x7FFFFFFFu
        ctx.SendSrtcpIndex <- index

        // Encrypt everything after the first 8 bytes (header + sender SSRC).
        let iv = generateSrtcpIv ctx.SendRtcpKeys.SaltKey ssrc index
        aesCmEncrypt ctx.SendRtcpKeys.EncryptionKey iv (buffer.Slice(8, rtcpLen - 8))

        // Append E-flag (set) || 31-bit SRTCP index.
        let e = index ||| 0x80000000u
        buffer.[rtcpLen] <- byte (e >>> 24)
        buffer.[rtcpLen + 1] <- byte (e >>> 16)
        buffer.[rtcpLen + 2] <- byte (e >>> 8)
        buffer.[rtcpLen + 3] <- byte e

        let authedLen = rtcpLen + 4
        let tag = computeSrtcpAuthTag ctx.SendRtcpKeys (buffer.Slice(0, authedLen).ToArray().AsSpan())
        tag.AsSpan().CopyTo(buffer.Slice(authedLen))
        authedLen + 10

    /// Verify + decrypt an SRTCP packet in place. Returns the length of the
    /// plaintext RTCP compound (excluding the index word and auth tag).
    let unprotectRtcp (ctx: SrtpContext) (data: Span<byte>) : Result<int, WebRtcError> =
        if data.Length < 8 + 4 + 10 then
            Error (CryptoError "Packet too short for SRTCP")
        else
            let authedLen = data.Length - 10
            let receivedTag = data.Slice(authedLen, 10).ToArray()
            let computedTag = computeSrtcpAuthTag ctx.ReceiveRtcpKeys (data.Slice(0, authedLen).ToArray().AsSpan())

            if not (receivedTag.AsSpan().SequenceEqual(computedTag.AsSpan())) then
                Error (CryptoError "SRTCP authentication failed")
            else
                let indexOffset = data.Length - 14
                let indexWord =
                    (uint32 data.[indexOffset] <<< 24) |||
                    (uint32 data.[indexOffset + 1] <<< 16) |||
                    (uint32 data.[indexOffset + 2] <<< 8) |||
                    uint32 data.[indexOffset + 3]

                let encrypted = (indexWord &&& 0x80000000u) <> 0u
                let index = indexWord &&& 0x7FFFFFFFu
                let rtcpLen = data.Length - 14

                if encrypted then
                    let ssrc =
                        (uint32 data.[4] <<< 24) |||
                        (uint32 data.[5] <<< 16) |||
                        (uint32 data.[6] <<< 8) |||
                        uint32 data.[7]
                    let iv = generateSrtcpIv ctx.ReceiveRtcpKeys.SaltKey ssrc index
                    aesCmEncrypt ctx.ReceiveRtcpKeys.EncryptionKey iv (data.Slice(8, rtcpLen - 8))

                Ok rtcpLen
