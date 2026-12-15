namespace Rbt.WebRtc.Dtls

open System
open System.Collections.Concurrent
open System.Collections.Generic
open System.Threading
open System.Threading.Tasks
open Fsssl
open Fsssl.Constants
open Fsssl.Dtls

/// SRTP Protection Profiles (RFC 5764 / RFC 7714)
module SrtpProfiles =
    let SRTP_AES128_CM_HMAC_SHA1_80 = Dtls12.SrtpProfile.AES128_CM_HMAC_SHA1_80
    let SRTP_AES128_CM_HMAC_SHA1_32 = Dtls12.SrtpProfile.AES128_CM_HMAC_SHA1_32
    let SRTP_AEAD_AES_128_GCM = Dtls12.SrtpProfile.AEAD_AES_128_GCM
    let SRTP_AEAD_AES_256_GCM = Dtls12.SrtpProfile.AEAD_AES_256_GCM

/// Thread-safe driver around a sans-IO `DtlsConnection` implementing `IDtlsTransport`
/// with a retransmit timer driving `DtlsConnection.HandleTimeout` / `NextTimeout`.
type DtlsConnectionDriver internal
    (
        role: DtlsRole,
        certificate: DtlsCertificate,
        remoteFingerprints: string list,
        sendPacket: byte array -> unit,
        onStateChange: DtlsState -> unit,
        onKeys: DtlsKeys -> unit
    ) as this =

    let gate = obj()
    let appDataQueue = new BlockingCollection<byte array>(256)
    let handshakeTcs = TaskCompletionSource<Result<DtlsKeys, Rbt.WebRtc.WebRtcError>>(TaskCreationOptions.RunContinuationsAsynchronously)
    let mutable closed = false
    let mutable disposed = false

    let verifyPeer = DtlsCertificate.verifyPeerCertificate remoteFingerprints
    let config = Dtls12.defaultConfig certificate.Credential verifyPeer
    let conn =
        match role with
        | DtlsRole.Client -> Dtls12.DtlsConnection.CreateClient(BclCrypto.provider, config)
        | DtlsRole.Server -> Dtls12.DtlsConnection.CreateServer(BclCrypto.provider, config)

    let sendDatagrams (datagrams: byte array list) =
        for d in datagrams do
            try sendPacket d with _ -> ()

    let mutable timer : Timer = null

    let scheduleTimerLocked () =
        if not closed && not disposed && not (isNull timer) then
            match conn.NextTimeout with
            | Some deadline ->
                let delay = max 1L (deadline - Environment.TickCount64)
                let clamped = int (min delay (int64 Int32.MaxValue))
                try timer.Change(clamped, Timeout.Infinite) |> ignore with _ -> ()
            | None ->
                try timer.Change(Timeout.Infinite, Timeout.Infinite) |> ignore with _ -> ()

    let failHandshakeLocked reason err =
        onStateChange (DtlsState.Failed reason)
        handshakeTcs.TrySetResult(Error err) |> ignore

    let processOutputLocked (output: Dtls12.DtlsOutput) : byte array list =
        for ev in output.Events do
            match ev with
            | Dtls12.HandshakeComplete ->
                match conn.SrtpKeys with
                | Some skm ->
                    let keys = DtlsKeys.ofSrtpKeyingMaterial skm
                    onKeys keys
                    onStateChange DtlsState.Connected
                    handshakeTcs.TrySetResult(Ok keys) |> ignore
                | None ->
                    let msg = "DTLS handshake completed without negotiated SRTP profile"
                    failHandshakeLocked msg (Rbt.WebRtc.CryptoError msg)
            | Dtls12.ApplicationData data ->
                if not appDataQueue.IsAddingCompleted then
                    appDataQueue.TryAdd(data) |> ignore
            | Dtls12.LocalFatalAlert desc ->
                let msg =
                    if desc = Alert.badCertificate then
                        "DTLS peer certificate fingerprint verification failed (bad_certificate)"
                    else
                        $"DTLS local fatal alert: {desc}"
                failHandshakeLocked msg (Rbt.WebRtc.CryptoError msg)
            | Dtls12.PeerAlert (level, desc) ->
                if level = AlertLevel.fatal then
                    let msg = $"DTLS peer fatal alert: {desc}"
                    failHandshakeLocked msg (Rbt.WebRtc.CryptoError msg)
            | Dtls12.HandshakeTimedOut ->
                failHandshakeLocked "DTLS handshake timed out" (Rbt.WebRtc.CryptoError "DTLS handshake timeout")
            | Dtls12.PeerClosed ->
                closed <- true
                onStateChange DtlsState.Closed
                appDataQueue.CompleteAdding()
                handshakeTcs.TrySetResult(Error (Rbt.WebRtc.CryptoError "DTLS peer closed connection")) |> ignore

        scheduleTimerLocked ()
        output.Datagrams

    do
        timer <- new Timer(TimerCallback(fun _ -> this.OnTimeout()), null, Timeout.Infinite, Timeout.Infinite)

    member _.HandshakeTask = handshakeTcs.Task

    member _.Start() =
        let datagrams =
            lock gate (fun () ->
                if closed || disposed then []
                else
                    onStateChange DtlsState.Handshaking
                    conn.Start() |> processOutputLocked)
        sendDatagrams datagrams

    member _.ReceiveDatagram(data: byte array) =
        let datagrams =
            lock gate (fun () ->
                if closed || disposed || conn.IsClosed then []
                else conn.Receive(data) |> processOutputLocked)
        sendDatagrams datagrams

    member private _.OnTimeout() =
        let datagrams =
            lock gate (fun () ->
                if closed || disposed || conn.IsClosed then []
                else conn.HandleTimeout() |> processOutputLocked)
        sendDatagrams datagrams

    member _.Close() =
        let datagrams =
            lock gate (fun () ->
                if closed then []
                else
                    closed <- true
                    onStateChange DtlsState.Closed
                    appDataQueue.CompleteAdding()
                    if not (isNull timer) then
                        try timer.Change(Timeout.Infinite, Timeout.Infinite) |> ignore with _ -> ()
                    handshakeTcs.TrySetResult(Error (Rbt.WebRtc.CryptoError "DTLS session closed")) |> ignore
                    if conn.IsClosed then [] else conn.Close())
        sendDatagrams datagrams

    interface IDtlsTransport with
        member _.Send(data: byte array) =
            let datagram =
                lock gate (fun () ->
                    if closed || not conn.IsConnected then
                        invalidOp "DTLS transport is not connected"
                    conn.Send(data))
            sendDatagrams [ datagram ]

        member _.Receive(buf: byte array, offset: int, length: int, waitMillis: int) =
            let mutable item : byte array = null
            if appDataQueue.TryTake(&item, waitMillis) then
                let copyLen = min length item.Length
                Buffer.BlockCopy(item, 0, buf, offset, copyLen)
                copyLen
            else
                -1

        member this.Close() =
            this.Close()

    interface IDisposable with
        member this.Dispose() =
            if not disposed then
                this.Close()
                lock gate (fun () ->
                    if not disposed then
                        disposed <- true
                        if not (isNull timer) then timer.Dispose()
                        appDataQueue.Dispose())

type DtlsSession = {
    Certificate: DtlsCertificate
    RemoteFingerprints: ResizeArray<string>
    EarlyPackets: Queue<byte array>
    Lock: obj
    mutable Role: DtlsRole
    mutable Driver: DtlsConnectionDriver option
    mutable DtlsTransport: IDtlsTransport option
    mutable State: DtlsState
    mutable Keys: DtlsKeys option
}

module DtlsSession =
    let createWithFingerprints (certificate: DtlsCertificate) (remoteFingerprints: string list) : DtlsSession =
        {
            Certificate = certificate
            RemoteFingerprints = ResizeArray(remoteFingerprints)
            EarlyPackets = Queue<byte array>()
            Lock = obj()
            Role = DtlsRole.Server
            Driver = None
            DtlsTransport = None
            State = DtlsState.Initial
            Keys = None
        }

    let create (certificate: DtlsCertificate) : DtlsSession =
        createWithFingerprints certificate []

    let setRemoteFingerprint (fingerprint: string) (session: DtlsSession) =
        lock session.Lock (fun () ->
            if not (String.IsNullOrWhiteSpace fingerprint) && not (session.RemoteFingerprints.Contains fingerprint) then
                session.RemoteFingerprints.Add fingerprint)

    let setRemoteFingerprints (fingerprints: string list) (session: DtlsSession) =
        lock session.Lock (fun () ->
            session.RemoteFingerprints.Clear()
            for fp in fingerprints do
                if not (String.IsNullOrWhiteSpace fp) then
                    session.RemoteFingerprints.Add fp)

    let startHandshake
        (role: DtlsRole)
        (session: DtlsSession)
        (sendPacket: byte array -> unit)
        (ct: CancellationToken)
        : Task<Result<DtlsKeys, Rbt.WebRtc.WebRtcError>> =

        let driver, queued =
            lock session.Lock (fun () ->
                session.Role <- role
                let fps = List.ofSeq session.RemoteFingerprints
                let drv =
                    new DtlsConnectionDriver(
                        role,
                        session.Certificate,
                        fps,
                        sendPacket,
                        (fun s -> session.State <- s),
                        (fun k -> session.Keys <- Some k)
                    )
                session.Driver <- Some drv
                session.DtlsTransport <- Some (drv :> IDtlsTransport)
                let pending = [ while session.EarlyPackets.Count > 0 do yield session.EarlyPackets.Dequeue() ]
                drv, pending)

        let reg =
            if ct.CanBeCanceled then
                ct.Register(Action(fun () -> driver.Close())) |> Some
            else None

        driver.Start()
        for pkt in queued do
            driver.ReceiveDatagram(pkt)

        task {
            try
                return! driver.HandshakeTask
            finally
                match reg with
                | Some r -> r.Dispose()
                | None -> ()
        }

    let startServerHandshake
        (session: DtlsSession)
        (sendPacket: byte array -> unit)
        (ct: CancellationToken)
        : Task<Result<DtlsKeys, Rbt.WebRtc.WebRtcError>> =
        startHandshake DtlsRole.Server session sendPacket ct

    let startClientHandshake
        (session: DtlsSession)
        (sendPacket: byte array -> unit)
        (ct: CancellationToken)
        : Task<Result<DtlsKeys, Rbt.WebRtc.WebRtcError>> =
        startHandshake DtlsRole.Client session sendPacket ct

    let handleIncomingPacket (session: DtlsSession) (data: byte array) =
        let driverOpt =
            lock session.Lock (fun () ->
                match session.State with
                | DtlsState.Closed | DtlsState.Failed _ -> None
                | _ ->
                    match session.Driver with
                    | Some drv -> Some drv
                    | None ->
                        if session.EarlyPackets.Count < 128 then
                            session.EarlyPackets.Enqueue(data)
                        None)
        match driverOpt with
        | Some drv -> drv.ReceiveDatagram(data)
        | None -> ()

    let getKeys (session: DtlsSession) = session.Keys
    let getState (session: DtlsSession) = session.State
    let getTransport (session: DtlsSession) = session.DtlsTransport

    let close (session: DtlsSession) =
        let driverOpt =
            lock session.Lock (fun () ->
                session.State <- DtlsState.Closed
                session.EarlyPackets.Clear()
                session.Driver)
        match driverOpt with
        | Some drv -> (drv :> IDisposable).Dispose()
        | None -> ()
