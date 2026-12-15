namespace Rbt.WebRtc.Dtls

open System.Threading
open System.Threading.Tasks
open Rbt.WebRtc

type DtlsClientSession = {
    Inner: DtlsSession
} with
    member this.DtlsTransport = this.Inner.DtlsTransport
    member this.Certificate = this.Inner.Certificate
    member this.State = this.Inner.State
    member this.Keys = this.Inner.Keys

module DtlsClientSession =
    let createWithFingerprints (certificate: DtlsCertificate) (remoteFingerprints: string list) : DtlsClientSession =
        { Inner = DtlsSession.createWithFingerprints certificate remoteFingerprints }

    let create (certificate: DtlsCertificate) : DtlsClientSession =
        { Inner = DtlsSession.create certificate }

    let setRemoteFingerprint (fingerprint: string) (session: DtlsClientSession) =
        DtlsSession.setRemoteFingerprint fingerprint session.Inner

    let startClientHandshake
        (session: DtlsClientSession)
        (sendPacket: byte array -> unit)
        (ct: CancellationToken)
        : Task<Result<DtlsKeys, WebRtcError>> =
        DtlsSession.startClientHandshake session.Inner sendPacket ct

    let handleIncomingPacket (session: DtlsClientSession) (data: byte array) =
        DtlsSession.handleIncomingPacket session.Inner data

    let getKeys (session: DtlsClientSession) = session.Inner.Keys
    let getState (session: DtlsClientSession) = session.Inner.State
    let getTransport (session: DtlsClientSession) = session.Inner.DtlsTransport
    let close (session: DtlsClientSession) = DtlsSession.close session.Inner
