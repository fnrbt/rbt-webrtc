namespace Rbt.WebRtc.Dtls

open System
open System.Collections.Concurrent
open System.Collections.Generic
open System.Threading
open System.Threading.Tasks
open Org.BouncyCastle.Tls
open Org.BouncyCastle.Tls.Crypto
open Org.BouncyCastle.Tls.Crypto.Impl.BC
open Org.BouncyCastle.Security
open Org.BouncyCastle.Crypto.Parameters
open Rbt.WebRtc
open Rbt.WebRtc.Rtp

/// BouncyCastle-backed implementation of the IDtlsTransport seam.
type internal BcDtlsTransport(inner: Org.BouncyCastle.Tls.DtlsTransport) =
    interface IDtlsTransport with
        member _.Send data = inner.Send(ReadOnlySpan data)
        member _.Receive(buf, offset, length, waitMillis) = inner.Receive(buf, offset, length, waitMillis)
        member _.Close() = inner.Close()

/// SRTP Protection Profiles (RFC 5764)
module SrtpProfiles =
    let SRTP_AES128_CM_HMAC_SHA1_80 = 0x0001
    let SRTP_AES128_CM_HMAC_SHA1_32 = 0x0002

/// TLS server implementation for WebRTC DTLS-SRTP
type WebRtcTlsServer(certificate: DtlsCertificate) =
    inherit DefaultTlsServer(BcTlsCrypto(SecureRandom()))

    let mutable srtpMki: byte array = Array.empty
    let mutable selectedProfile = SrtpProfiles.SRTP_AES128_CM_HMAC_SHA1_80
    let mutable exportedKeyingMaterial: byte array option = None

    member private this.BcCrypto = this.Crypto :?> BcTlsCrypto

    member private this.ServerContext: TlsServerContext =
        // Access protected field via reflection
        let field = typeof<AbstractTlsServer>.GetField("m_context",
            Reflection.BindingFlags.NonPublic ||| Reflection.BindingFlags.Instance)
        field.GetValue(this) :?> TlsServerContext

    override _.GetSupportedVersions() =
        ProtocolVersion.DTLSv12.Only()

    override _.GetCipherSuites() =
        [|
            CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
            CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
            CipherSuite.TLS_RSA_WITH_AES_128_GCM_SHA256
            CipherSuite.TLS_RSA_WITH_AES_256_GCM_SHA384
        |]

    override this.GetCredentials() =
        // Parse our certificate
        let bcCert = Org.BouncyCastle.X509.X509CertificateParser().ReadCertificate(certificate.CertificateChain)
        let tlsCert = BcTlsCertificate(this.BcCrypto, bcCert.GetEncoded())
        let certChain = Certificate([| tlsCert |])

        // Create RSA credentials
        let privateKey = certificate.PrivateKey :?> RsaKeyParameters
        BcDefaultTlsCredentialedSigner(
            TlsCryptoParameters(this.ServerContext),
            this.BcCrypto,
            privateKey,
            certChain,
            SignatureAndHashAlgorithm(HashAlgorithm.sha256, SignatureAlgorithm.rsa)
        )

    override _.GetCertificateRequest() = null

    override this.NotifyHandshakeComplete() =
        base.NotifyHandshakeComplete()
        // Export SRTP keying material from within this callback as required by BouncyCastle
        // For SRTP_AES128_CM_HMAC_SHA1_80: 16 byte key + 14 byte salt per direction = 60 bytes
        try
            let keyMaterialLength = (16 + 14) * 2
            let keyMaterial = this.ServerContext.ExportKeyingMaterial("EXTRACTOR-dtls_srtp", null, keyMaterialLength)
            exportedKeyingMaterial <- Some keyMaterial
        with _ -> ()

    override this.GetServerExtensions() =
        let extensions =
            let baseExt = base.GetServerExtensions()
            if baseExt = null then Dictionary<int, byte array>() :> IDictionary<int, byte array>
            else baseExt

        // Add use_srtp extension (type 14) in server response
        // Format: 2 bytes for single profile + 1 byte MKI length (0)
        let srtpResponse = [|
            0uy; 2uy;  // 2 bytes for profile list length
            byte (selectedProfile >>> 8); byte (selectedProfile &&& 0xFF)  // Selected profile
            0uy  // MKI length = 0
        |]
        extensions.[14] <- srtpResponse
        extensions

    override this.ProcessClientExtensions(clientExtensions) =
        base.ProcessClientExtensions(clientExtensions)

        // Process use_srtp extension from client (type 14)
        if clientExtensions <> null && clientExtensions.ContainsKey(14) then
            let srtpData = clientExtensions.[14]
            if srtpData <> null && srtpData.Length >= 3 then
                let listLen = (int srtpData.[0] <<< 8) ||| int srtpData.[1]
                if listLen >= 2 && srtpData.Length >= 2 + listLen then
                    // Parse offered profiles
                    let profileCount = listLen / 2
                    let mutable found = false
                    for i in 0 .. profileCount - 1 do
                        if not found then
                            let offset = 2 + i * 2
                            let profile = (int srtpData.[offset] <<< 8) ||| int srtpData.[offset + 1]
                            // Accept AES128_CM_HMAC_SHA1_80 (most common)
                            if profile = SrtpProfiles.SRTP_AES128_CM_HMAC_SHA1_80 then
                                selectedProfile <- profile
                                found <- true
                            elif profile = SrtpProfiles.SRTP_AES128_CM_HMAC_SHA1_32 && not found then
                                selectedProfile <- profile
                                found <- true

                    // Parse MKI if present
                    let mkiOffset = 2 + listLen
                    if mkiOffset < srtpData.Length then
                        let mkiLen = int srtpData.[mkiOffset]
                        if mkiLen > 0 && mkiOffset + 1 + mkiLen <= srtpData.Length then
                            srtpMki <- Array.sub srtpData (mkiOffset + 1) mkiLen

    member _.GetExportedKeyingMaterial() = exportedKeyingMaterial

    member _.SelectedSrtpProfile = selectedProfile
    member _.SrtpMki = srtpMki

/// Datagram transport adapter for BouncyCastle DTLS
type QueuedDatagramTransport(sendPacket: byte array -> unit, receiveQueue: BlockingCollection<byte array>) =

    interface DatagramTransport with
        member _.GetReceiveLimit() = 1500
        member _.GetSendLimit() = 1500

        // Legacy array-based receive (still required by interface)
        member _.Receive(buf, off, len, waitMillis) =
            let mutable data: byte array = null
            if receiveQueue.TryTake(&data, waitMillis) then
                let copyLen = min len data.Length
                Buffer.BlockCopy(data, 0, buf, off, copyLen)
                copyLen
            else
                -1

        // Span-based receive (new in BC 2.x)
        member _.Receive(buffer: Span<byte>, waitMillis: int) =
            let mutable data: byte array = null
            if receiveQueue.TryTake(&data, waitMillis) then
                let copyLen = min buffer.Length data.Length
                data.AsSpan(0, copyLen).CopyTo(buffer)
                copyLen
            else
                -1

        // Legacy array-based send
        member _.Send(buf, off, len) =
            let data = Array.zeroCreate len
            Buffer.BlockCopy(buf, off, data, 0, len)
            sendPacket data

        // Span-based send (new in BC 2.x)
        member _.Send(buffer: ReadOnlySpan<byte>) =
            let data = buffer.ToArray()
            sendPacket data

        member _.Close() = ()

type DtlsSession = {
    mutable Server: WebRtcTlsServer option
    mutable DtlsTransport: IDtlsTransport option
    ReceiveQueue: BlockingCollection<byte array>
    Certificate: DtlsCertificate
    mutable State: DtlsState
    mutable Keys: DtlsKeys option
}

module DtlsSession =
    let create certificate =
        {
            Server = None
            DtlsTransport = None
            ReceiveQueue = new BlockingCollection<byte array>(100)
            Certificate = certificate
            State = DtlsState.Initial
            Keys = None
        }

    let startServerHandshake
        (session: DtlsSession)
        (sendPacket: byte array -> unit)
        (ct: CancellationToken)
        : Task<Result<DtlsKeys, WebRtcError>> =

        Task.Run(fun () ->
            try
                session.State <- DtlsState.Handshaking

                let server = WebRtcTlsServer(session.Certificate)
                let protocol = DtlsServerProtocol()
                let transport = QueuedDatagramTransport(sendPacket, session.ReceiveQueue)

                session.Server <- Some server

                // Perform DTLS handshake - this blocks until complete
                let dtlsTransport = protocol.Accept(server, transport)
                session.DtlsTransport <- Some (BcDtlsTransport(dtlsTransport) :> IDtlsTransport)

                // Get SRTP keying material (already exported in NotifyHandshakeComplete callback)
                let keyingMaterial =
                    match server.GetExportedKeyingMaterial() with
                    | Some km -> km
                    | None -> failwith "Keying material not exported"

                // Layout per RFC 5764 Section 4.2:
                // client_write_SRTP_master_key | server_write_SRTP_master_key |
                // client_write_SRTP_master_salt | server_write_SRTP_master_salt
                let keys = {
                    ClientWriteKey = Array.sub keyingMaterial 0 16
                    ServerWriteKey = Array.sub keyingMaterial 16 16
                    ClientWriteSalt = Array.sub keyingMaterial 32 14
                    ServerWriteSalt = Array.sub keyingMaterial 46 14
                }

                session.State <- DtlsState.Connected
                session.Keys <- Some keys
                Ok keys

            with
            | :? TlsFatalAlert as ex ->
                session.State <- DtlsState.Failed $"DTLS alert: {ex.AlertDescription}"
                Error (CryptoError $"DTLS handshake failed: alert {ex.AlertDescription}")
            | :? TlsTimeoutException ->
                session.State <- DtlsState.Failed "Timeout"
                Error (CryptoError "DTLS handshake timeout")
            | ex ->
                session.State <- DtlsState.Failed ex.Message
                Error (CryptoError $"DTLS error: {ex.Message}")
        , ct)

    let handleIncomingPacket (session: DtlsSession) (data: byte array) =
        match session.State with
        | DtlsState.Handshaking | DtlsState.Initial | DtlsState.Connected ->
            session.ReceiveQueue.TryAdd(data) |> ignore
        | _ -> ()

    let getKeys (session: DtlsSession) = session.Keys
    let getState (session: DtlsSession) = session.State

    let close (session: DtlsSession) =
        session.State <- DtlsState.Closed
        session.ReceiveQueue.CompleteAdding()
        match session.DtlsTransport with
        | Some t -> t.Close()
        | None -> ()
