namespace Rbt.WebRtc.Transport

open System
open System.Net
open System.Net.Sockets
open System.Threading
open System.Threading.Tasks
open Rbt.WebRtc
open Rbt.WebRtc.Rtp

type UdpPacket = {
    Data: byte array
    RemoteEndpoint: IPEndPoint
    ReceivedAt: DateTimeOffset
}

type UdpTransportConfig = {
    BindAddress: IPAddress
    Port: int
    ReceiveBufferSize: int
    SendBufferSize: int
}

module UdpTransportConfig =
    let defaultConfig port = {
        BindAddress = IPAddress.Any
        Port = port
        ReceiveBufferSize = 1024 * 1024
        SendBufferSize = 1024 * 1024
    }

type UdpTransport(config: UdpTransportConfig) =
    let socket = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp)
    let mutable disposed = false
    let localEndpoint = IPEndPoint(config.BindAddress, config.Port)

    let receiveEventArgsPool =
        let pool = System.Collections.Concurrent.ConcurrentBag<SocketAsyncEventArgs>()
        for _ in 1..4 do
            let args = new SocketAsyncEventArgs()
            args.SetBuffer(Array.zeroCreate<byte> 2048, 0, 2048)
            args.RemoteEndPoint <- IPEndPoint(IPAddress.Any, 0)
            pool.Add(args)
        pool

    let sendEventArgsPool =
        let pool = System.Collections.Concurrent.ConcurrentBag<SocketAsyncEventArgs>()
        for _ in 1..4 do
            let args = new SocketAsyncEventArgs()
            args.SetBuffer(Array.zeroCreate<byte> 2048, 0, 2048)
            pool.Add(args)
        pool

    do
        socket.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true)
        socket.ReceiveBufferSize <- config.ReceiveBufferSize
        socket.SendBufferSize <- config.SendBufferSize
        socket.Bind(localEndpoint)

    member _.LocalEndpoint =
        socket.LocalEndPoint :?> IPEndPoint

    member _.ReceiveAsync(ct: CancellationToken) : Task<UdpPacket> =
        task {
            let buffer = Array.zeroCreate<byte> 2048
            let endpoint: EndPoint = IPEndPoint(IPAddress.Any, 0)
            let! result = socket.ReceiveFromAsync(buffer.AsMemory(), SocketFlags.None, endpoint, ct)
            return {
                Data = buffer.[..result.ReceivedBytes-1]
                RemoteEndpoint = result.RemoteEndPoint :?> IPEndPoint
                ReceivedAt = DateTimeOffset.UtcNow
            }
        }

    /// Optional TURN router. Given (data, intended endpoint) it may return
    /// (wrapped data, redirected endpoint) — used to transparently relay
    /// outbound packets for peers reached through a TURN allocation.
    /// Default passes through unchanged; the host sets it once a TurnClient
    /// exists. This is the single send chokepoint, so wrapping it here
    /// makes every outbound path (STUN replies, DTLS, SRTP) TURN-aware.
    member val TurnRoute : byte array -> IPEndPoint -> (byte array * IPEndPoint) option =
        (fun _ _ -> None) with get, set

    member this.SendAsync(data: byte array, endpoint: IPEndPoint, ct: CancellationToken) : Task<unit> =
        task {
            match this.TurnRoute data endpoint with
            | Some (wrapped, dest) -> socket.SendTo(wrapped, dest) |> ignore
            | None -> socket.SendTo(data, endpoint) |> ignore
        }

    member this.SendAsync(data: ReadOnlyMemory<byte>, endpoint: IPEndPoint, ct: CancellationToken) : Task<unit> =
        task {
            let bytes = data.ToArray()
            match this.TurnRoute bytes endpoint with
            | Some (wrapped, dest) -> socket.SendTo(wrapped, dest) |> ignore
            | None -> socket.SendTo(bytes, endpoint) |> ignore
        }

    member this.StartReceiveLoop(handler: UdpPacket -> unit, ct: CancellationToken) =
        Task.Run(Func<Task>(fun () -> task {
            while not ct.IsCancellationRequested && not disposed do
                try
                    let! packet = this.ReceiveAsync(ct)
                    handler packet
                with
                | :? OperationCanceledException -> ()
                | :? SocketException as ex when ex.SocketErrorCode = SocketError.OperationAborted -> ()
                | ex -> eprintfn "Receive error: %s" ex.Message
        }), ct) |> ignore

    interface IDisposable with
        member _.Dispose() =
            if not disposed then
                disposed <- true
                socket.Close()
                socket.Dispose()

type UdpTransportPool(basePort: int, count: int) =
    let transports =
        [| for i in 0 .. count - 1 ->
            new UdpTransport(UdpTransportConfig.defaultConfig (basePort + i)) |]

    let mutable nextIndex = 0
    let lockObj = obj()

    member _.GetTransport() =
        lock lockObj (fun () ->
            let transport = transports.[nextIndex]
            nextIndex <- (nextIndex + 1) % count
            transport)

    member _.GetAllTransports() = transports |> Array.toList

    interface IDisposable with
        member _.Dispose() =
            for t in transports do
                (t :> IDisposable).Dispose()
