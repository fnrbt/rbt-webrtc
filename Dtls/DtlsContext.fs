namespace Rbt.WebRtc.Dtls

open System
open System.Security.Cryptography
open System.Security.Cryptography.X509Certificates
open Org.BouncyCastle.Crypto
open Org.BouncyCastle.Crypto.Generators
open Org.BouncyCastle.Crypto.Operators
open Org.BouncyCastle.Crypto.Parameters
open Org.BouncyCastle.Math
open Org.BouncyCastle.Pkcs
open Org.BouncyCastle.Security
open Org.BouncyCastle.X509
open Org.BouncyCastle.Asn1.X509
open Rbt.WebRtc
open Rbt.WebRtc.Rtp

type DtlsCertificate = {
    Certificate: X509Certificate2
    PrivateKey: AsymmetricKeyParameter
    Fingerprint: string
    CertificateChain: byte array  // DER-encoded certificate for BouncyCastle
}

module DtlsCertificate =
    let generateSelfSigned () =
        let random = SecureRandom()
        let keyGenParams = KeyGenerationParameters(random, 2048)
        let keyGen = RsaKeyPairGenerator()
        keyGen.Init(keyGenParams)
        let keyPair = keyGen.GenerateKeyPair()

        let certGen = X509V3CertificateGenerator()
        let serialNumber = BigInteger.ProbablePrime(120, random)
        certGen.SetSerialNumber(serialNumber)

        let cn = X509Name("CN=WebRTC SFU")
        certGen.SetIssuerDN(cn)
        certGen.SetSubjectDN(cn)

        let notBefore = DateTime.UtcNow.AddDays(-1.0)
        let notAfter = DateTime.UtcNow.AddYears(1)
        certGen.SetNotBefore(notBefore)
        certGen.SetNotAfter(notAfter)

        certGen.SetPublicKey(keyPair.Public)

        let signatureFactory = Asn1SignatureFactory("SHA256WITHRSA", keyPair.Private, random)
        let bcCert = certGen.Generate(signatureFactory)

        let store = Pkcs12StoreBuilder().Build()
        let certEntry = X509CertificateEntry(bcCert)
        let keyEntry = AsymmetricKeyEntry(keyPair.Private)
        store.SetKeyEntry("webrtc", keyEntry, [| certEntry |])

        use ms = new IO.MemoryStream()
        store.Save(ms, [||], random)
        let pfxBytes = ms.ToArray()

        let x509Cert = new X509Certificate2(pfxBytes, "", X509KeyStorageFlags.Exportable)

        let certDer = bcCert.GetEncoded()
        use sha256 = SHA256.Create()
        let hash = sha256.ComputeHash(certDer)
        let fingerprint =
            hash
            |> Array.map (fun b -> b.ToString("X2"))
            |> String.concat ":"
            |> sprintf "sha-256 %s"

        {
            Certificate = x509Cert
            PrivateKey = keyPair.Private
            Fingerprint = fingerprint
            CertificateChain = certDer
        }

    let getFingerprint (cert: DtlsCertificate) = cert.Fingerprint

    let verifyRemoteFingerprint (cert: DtlsCertificate) (remoteFingerprint: string) =
        let normalized (s: string) =
            s.ToUpperInvariant()
                .Replace(" ", "")
                .Replace("-", "")
        normalized cert.Fingerprint = normalized remoteFingerprint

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
    ClientWriteKey: byte array
    ServerWriteKey: byte array
    ClientWriteSalt: byte array
    ServerWriteSalt: byte array
}

/// Post-handshake application-data channel (used for SCTP/DataChannels).
/// This is the only DTLS transport type exposed outside the Dtls folder, so the
/// BouncyCastle-backed implementation can be swapped without touching callers.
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
