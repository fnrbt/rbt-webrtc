namespace Rbt.WebRtc.Dtls

open System
open System.Collections.Concurrent
open System.Threading
open System.Threading.Tasks
open Org.BouncyCastle.Tls
open Org.BouncyCastle.Tls.Crypto
open Org.BouncyCastle.Tls.Crypto.Impl.BC
open Org.BouncyCastle.Security
open Org.BouncyCastle.Crypto.Parameters
open Rbt.WebRtc
open Rbt.WebRtc.Rtp

/// TLS client implementation for WebRTC DTLS-SRTP (browser/controlling role)
type WebRtcTlsClient(certificate: DtlsCertificate) =
    inherit DefaultTlsClient(BcTlsCrypto(SecureRandom()))

    let mutable exportedKeyingMaterial: byte array option = None
    let mutable selectedProfile = SrtpProfiles.SRTP_AES128_CM_HMAC_SHA1_80

    member private this.BcCrypto = this.Crypto :?> BcTlsCrypto

    member private this.ClientContext: TlsClientContext =
        let field = typeof<AbstractTlsClient>.GetField("m_context",
            Reflection.BindingFlags.NonPublic ||| Reflection.BindingFlags.Instance)
        field.GetValue(this) :?> TlsClientContext

    override _.GetSupportedVersions() =
        ProtocolVersion.DTLSv12.Only()

    override _.GetCipherSuites() =
        [|
            CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
            CipherSuite.TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA
            CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
            CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
            CipherSuite.TLS_RSA_WITH_AES_128_GCM_SHA256
        |]

    override this.GetAuthentication() =
        { new TlsAuthentication with
            member _.NotifyServerCertificate(_serverCertificate) =
                ()
            member this2.GetClientCredentials(certificateRequest) =
                // Provide our RSA certificate (LiveKit may or may not require it)
                try
                    let bcCert = Org.BouncyCastle.X509.X509CertificateParser().ReadCertificate(certificate.CertificateChain)
                    let tlsCert = BcTlsCertificate(this.BcCrypto, bcCert.GetEncoded())
                    let certChain = Certificate([| tlsCert |])
                    let privateKey = certificate.PrivateKey :?> RsaKeyParameters
                    BcDefaultTlsCredentialedSigner(
                        TlsCryptoParameters(this.ClientContext),
                        this.BcCrypto,
                        privateKey,
                        certChain,
                        SignatureAndHashAlgorithm(HashAlgorithm.sha256, SignatureAlgorithm.rsa)
                    )
                with _ -> null
        }

    override this.NotifyHandshakeComplete() =
        base.NotifyHandshakeComplete()
        try
            let keyMaterialLength = (16 + 14) * 2  // 60 bytes for AES128_CM_HMAC_SHA1_80
            let keyMaterial = this.ClientContext.ExportKeyingMaterial("EXTRACTOR-dtls_srtp", null, keyMaterialLength)
            exportedKeyingMaterial <- Some keyMaterial
        with _ -> ()

    override this.GetClientExtensions() =
        let extensions =
            let baseExt = base.GetClientExtensions()
            if baseExt = null then System.Collections.Generic.Dictionary<int, byte array>() :> System.Collections.Generic.IDictionary<int, byte array>
            else baseExt

        // Add use_srtp extension (type 14) in ClientHello
        // Offer SRTP_AES128_CM_HMAC_SHA1_80
        let srtpOffer = [|
            0uy; 2uy  // 2 bytes profile list length
            0uy; 1uy  // SRTP_AES128_CM_HMAC_SHA1_80
            0uy       // MKI length = 0
        |]
        extensions.[14] <- srtpOffer
        extensions

    override _.ProcessServerExtensions(serverExtensions) =
        base.ProcessServerExtensions(serverExtensions)
        // Parse server's use_srtp response to confirm profile selection
        if serverExtensions <> null && serverExtensions.ContainsKey(14) then
            let srtpData = serverExtensions.[14]
            if srtpData <> null && srtpData.Length >= 4 then
                let profile = (int srtpData.[2] <<< 8) ||| int srtpData.[3]
                selectedProfile <- profile

    member _.GetExportedKeyingMaterial() = exportedKeyingMaterial
    member _.SelectedSrtpProfile = selectedProfile


type DtlsClientSession = {
    mutable Client: WebRtcTlsClient option
    mutable DtlsTransport: IDtlsTransport option
    ReceiveQueue: BlockingCollection<byte array>
    Certificate: DtlsCertificate
    mutable State: DtlsState
    mutable Keys: DtlsKeys option
}

module DtlsClientSession =
    let create certificate =
        {
            Client = None
            DtlsTransport = None
            ReceiveQueue = new BlockingCollection<byte array>(100)
            Certificate = certificate
            State = DtlsState.Initial
            Keys = None
        }

    let startClientHandshake
        (session: DtlsClientSession)
        (sendPacket: byte array -> unit)
        (ct: CancellationToken)
        : Task<Result<DtlsKeys, WebRtcError>> =

        Task.Run(fun () ->
            try
                session.State <- DtlsState.Handshaking

                let client = WebRtcTlsClient(session.Certificate)
                let protocol = DtlsClientProtocol()
                let transport = QueuedDatagramTransport(sendPacket, session.ReceiveQueue)

                session.Client <- Some client

                // Perform DTLS client handshake — sends ClientHello first
                let dtlsTransport = protocol.Connect(client, transport)
                session.DtlsTransport <- Some (BcDtlsTransport(dtlsTransport) :> IDtlsTransport)

                let keyingMaterial =
                    match client.GetExportedKeyingMaterial() with
                    | Some km -> km
                    | None -> failwith "Keying material not exported"

                // Layout per RFC 5764 Section 4.2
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
                Error (CryptoError $"DTLS client handshake failed: alert {ex.AlertDescription}")
            | :? TlsTimeoutException ->
                session.State <- DtlsState.Failed "Timeout"
                Error (CryptoError "DTLS client handshake timeout")
            | ex ->
                session.State <- DtlsState.Failed ex.Message
                Error (CryptoError $"DTLS client error: {ex.Message}")
        , ct)

    let handleIncomingPacket (session: DtlsClientSession) (data: byte array) =
        match session.State with
        | DtlsState.Handshaking | DtlsState.Initial | DtlsState.Connected ->
            session.ReceiveQueue.TryAdd(data) |> ignore
        | _ -> ()

    let getKeys (session: DtlsClientSession) = session.Keys
    let getState (session: DtlsClientSession) = session.State
    let getTransport (session: DtlsClientSession) = session.DtlsTransport

    let close (session: DtlsClientSession) =
        session.State <- DtlsState.Closed
        session.ReceiveQueue.CompleteAdding()
        match session.DtlsTransport with
        | Some t -> try t.Close() with _ -> ()
        | None -> ()
