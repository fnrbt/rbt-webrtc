namespace Rbt.WebRtc.Dtls

open System
open System.Security.Cryptography
open System.Security.Cryptography.X509Certificates
open Fsssl
open Fsssl.Dtls
open Fsssl.Dtls.Dtls12

type DtlsCertificate = {
    Certificate: X509Certificate2
    Credential: DtlsCredential
    Fingerprint: string
    CertificateChain: byte array // DER-encoded leaf certificate
}

module DtlsCertificate =
    /// Generate a self-signed ECDSA P-256 certificate using .NET BCL.
    let generateSelfSignedEcdsa () : DtlsCertificate =
        let key = ECDsa.Create(ECCurve.NamedCurves.nistP256)
        let req = CertificateRequest("CN=WebRTC", key, HashAlgorithmName.SHA256)
        let cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1.0), DateTimeOffset.UtcNow.AddYears(1))
        let der = cert.Export(X509ContentType.Cert)
        let fingerprint = DtlsFingerprint.sha256 BclCrypto.provider der
        let credential = BclCrypto.ecdsaCredential key [ der ]
        {
            Certificate = cert
            Credential = credential
            Fingerprint = fingerprint
            CertificateChain = der
        }

    /// Generate a self-signed RSA 2048-bit certificate using .NET BCL.
    let generateSelfSignedRsa () : DtlsCertificate =
        let key = RSA.Create(2048)
        let req = CertificateRequest("CN=WebRTC", key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
        let cert = req.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1.0), DateTimeOffset.UtcNow.AddYears(1))
        let der = cert.Export(X509ContentType.Cert)
        let fingerprint = DtlsFingerprint.sha256 BclCrypto.provider der
        let credential = BclCrypto.rsaCredential key [ der ]
        {
            Certificate = cert
            Credential = credential
            Fingerprint = fingerprint
            CertificateChain = der
        }

    /// Generate the default self-signed WebRTC certificate (ECDSA P-256).
    let generateSelfSigned () : DtlsCertificate =
        generateSelfSignedEcdsa ()

    let getFingerprint (cert: DtlsCertificate) = cert.Fingerprint

    let verifyRemoteFingerprint (cert: DtlsCertificate) (remoteFingerprint: string) =
        DtlsFingerprint.matches BclCrypto.provider remoteFingerprint cert.CertificateChain

    let verifyPeerCertificate (expectedFingerprints: string list) (peerChain: byte[] list) : bool =
        if List.isEmpty expectedFingerprints then true
        else DtlsFingerprint.verifier BclCrypto.provider expectedFingerprints peerChain

type DtlsState =
    | Initial
    | Handshaking
    | Connected
    | Failed of string
    | Closed

type DtlsRole =
    | Server
    | Client

type DtlsKeys = {
    Profile: int
    ClientWriteKey: byte array
    ServerWriteKey: byte array
    ClientWriteSalt: byte array
    ServerWriteSalt: byte array
}

module DtlsKeys =
    let ofSrtpKeyingMaterial (km: SrtpKeyingMaterial) : DtlsKeys =
        {
            Profile = km.Profile
            ClientWriteKey = km.ClientWriteKey
            ServerWriteKey = km.ServerWriteKey
            ClientWriteSalt = km.ClientWriteSalt
            ServerWriteSalt = km.ServerWriteSalt
        }

/// Post-handshake application-data channel (used for SCTP/DataChannels).
type IDtlsTransport =
    abstract Send : data: byte array -> unit
    abstract Receive : buf: byte array * offset: int * length: int * waitMillis: int -> int
    abstract Close : unit -> unit

type DtlsContext = {
    State: DtlsState
    Role: DtlsRole
    LocalCertificate: DtlsCertificate
    RemoteFingerprint: string option
    Keys: DtlsKeys option
    HandshakeData: byte array list
}

module DtlsContext =
    let create role cert =
        {
            State = Initial
            Role = role
            LocalCertificate = cert
            RemoteFingerprint = None
            Keys = None
            HandshakeData = []
        }

    let setRemoteFingerprint fp ctx =
        { ctx with RemoteFingerprint = Some fp }

    let isDtlsPacket (data: ReadOnlySpan<byte>) =
        data.Length > 0 &&
        data.[0] >= 20uy && data.[0] <= 63uy

    let getContentType (data: ReadOnlySpan<byte>) =
        if data.Length > 0 then Some data.[0] else None
