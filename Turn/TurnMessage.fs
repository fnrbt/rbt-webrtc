/// Minimal TURN (RFC 8656) message codec — just what the SFU's TURN
/// *client* needs: Allocate / Refresh / CreatePermission requests with
/// long-term-credential auth, and Send / Data indications for the data
/// plane (indications are unauthenticated). TURN is STUN-framed, so this
/// shares the STUN wire format but stays self-contained to avoid bending
/// the binding-only StunMessage module.
module Rbt.WebRtc.Turn.TurnMessage

open System
open System.Net
open System.Security.Cryptography
open System.Text

// STUN message types (method | class), the well-known TURN values.
let AllocateRequest          = 0x0003us
let AllocateSuccess          = 0x0103us
let AllocateError            = 0x0113us
let RefreshRequest           = 0x0004us
let RefreshSuccess           = 0x0104us
let RefreshError             = 0x0114us
let CreatePermissionRequest  = 0x0008us
let CreatePermissionSuccess  = 0x0108us
let CreatePermissionError    = 0x0118us
let SendIndication           = 0x0016us
let DataIndication           = 0x0017us

let private magicCookie = 0x2112A442u
let private magicCookieBytes = [| 0x21uy; 0x12uy; 0xA4uy; 0x42uy |]

// Attribute type codes.
let private aUsername          = 0x0006us
let private aMessageIntegrity  = 0x0008us
let private aErrorCode         = 0x0009us
let private aRealm             = 0x0014us
let private aNonce             = 0x0015us
let private aXorPeerAddress    = 0x0012us
let private aData              = 0x0013us
let private aXorRelayedAddress = 0x0016us
let private aRequestedTransport= 0x0019us
let private aLifetime          = 0x000Dus
let private aXorMappedAddress  = 0x0020us
let private aSoftware          = 0x8022us

type Attr =
    | Username of string
    | Realm of string
    | Nonce of string
    | ErrorCode of int * string
    | XorPeerAddress of IPEndPoint
    | XorRelayedAddress of IPEndPoint
    | XorMappedAddress of IPEndPoint
    | Data of byte[]
    | RequestedTransportUdp
    | Lifetime of uint32
    | Software of string
    /// MESSAGE-INTEGRITY is appended by `serialize` when credentials are
    /// supplied; callers never construct it directly.
    | Raw of uint16 * byte[]

type Msg = {
    Type: uint16
    TransactionId: byte[]
    Attrs: Attr list
}

/// Long-term-credential key: MD5(username ":" realm ":" password).
let longTermKey (username: string) (realm: string) (password: string) : byte[] =
    use md5 = MD5.Create()
    md5.ComputeHash(Encoding.UTF8.GetBytes(sprintf "%s:%s:%s" username realm password))

let newTransactionId () : byte[] =
    let b = Array.zeroCreate<byte> 12
    Random.Shared.NextBytes b
    b

// --- XOR-address (RFC 5389 §15.2), IPv4 only --------------------------------

let private xorEndpoint (txId: byte[]) (value: ReadOnlySpan<byte>) : IPEndPoint =
    // value: [0]=0 [1]=family [2..3]=xport [4..]=xaddr
    let port = ((int value.[2]) <<< 8 ||| int value.[3]) ^^^ 0x2112
    let family = value.[1]
    let addrLen = if family = 0x02uy then 16 else 4
    let xorKey = Array.append magicCookieBytes txId
    let addr = Array.zeroCreate<byte> addrLen
    for i in 0 .. addrLen - 1 do
        addr.[i] <- value.[4 + i] ^^^ xorKey.[i]
    IPEndPoint(IPAddress(addr), port)

let private writeXorEndpoint (txId: byte[]) (ep: IPEndPoint) : byte[] =
    let addr = ep.Address.GetAddressBytes()
    let xorKey = Array.append magicCookieBytes txId
    let xaddr = Array.mapi (fun i b -> b ^^^ xorKey.[i]) addr
    let xport = ep.Port ^^^ 0x2112
    Array.concat [
        [| 0uy; (if addr.Length = 16 then 0x02uy else 0x01uy)
           byte (xport >>> 8); byte xport |]
        xaddr
    ]

// --- serialize --------------------------------------------------------------

let private attrBody (txId: byte[]) (a: Attr) : uint16 * byte[] =
    match a with
    | Username s            -> aUsername, Encoding.UTF8.GetBytes s
    | Realm s               -> aRealm, Encoding.UTF8.GetBytes s
    | Nonce s               -> aNonce, Encoding.UTF8.GetBytes s
    | Software s            -> aSoftware, Encoding.UTF8.GetBytes s
    | RequestedTransportUdp -> aRequestedTransport, [| 17uy; 0uy; 0uy; 0uy |]
    | Lifetime secs         -> aLifetime, [| byte (secs >>> 24); byte (secs >>> 16); byte (secs >>> 8); byte secs |]
    | Data d                -> aData, d
    | XorPeerAddress ep     -> aXorPeerAddress, writeXorEndpoint txId ep
    | XorRelayedAddress ep  -> aXorRelayedAddress, writeXorEndpoint txId ep
    | XorMappedAddress ep   -> aXorMappedAddress, writeXorEndpoint txId ep
    | ErrorCode (code, r)   ->
        let rb = Encoding.UTF8.GetBytes r
        aErrorCode, Array.append [| 0uy; 0uy; byte (code / 100); byte (code % 100) |] rb
    | Raw (t, v)            -> t, v

let private writeTlv (buf: ResizeArray<byte>) (typ: uint16) (body: byte[]) =
    buf.Add(byte (typ >>> 8)); buf.Add(byte typ)
    buf.Add(byte (body.Length >>> 8)); buf.Add(byte body.Length)
    buf.AddRange body
    // pad to 4-byte boundary
    let pad = (4 - (body.Length % 4)) % 4
    for _ in 1 .. pad do buf.Add 0uy

/// Serialize a message. When `creds = Some(key)` a MESSAGE-INTEGRITY
/// attribute (HMAC-SHA1 over the message with the length field adjusted)
/// is appended — required on Allocate/Refresh/CreatePermission requests.
let serialize (msg: Msg) (creds: byte[] option) : byte[] =
    let body = ResizeArray<byte>()
    for a in msg.Attrs do
        let (t, v) = attrBody msg.TransactionId a
        writeTlv body t v

    let header (bodyLen: int) =
        [| byte (msg.Type >>> 8); byte msg.Type
           byte (bodyLen >>> 8); byte bodyLen
           0x21uy; 0x12uy; 0xA4uy; 0x42uy
           yield! msg.TransactionId |]

    match creds with
    | None ->
        Array.append (header body.Count) (body.ToArray())
    | Some key ->
        // Length field must count the to-be-appended MESSAGE-INTEGRITY (24 bytes).
        let pre = Array.append (header (body.Count + 24)) (body.ToArray())
        use hmac = new HMACSHA1(key)
        let mac = hmac.ComputeHash pre
        let mi = ResizeArray<byte>()
        writeTlv mi aMessageIntegrity mac
        Array.append pre (mi.ToArray())

// --- parse ------------------------------------------------------------------

let parse (data: byte[]) : Msg option =
    if data.Length < 20 then None
    else
        let typ = (uint16 data.[0] <<< 8) ||| uint16 data.[1]
        let len = (int data.[2] <<< 8) ||| int data.[3]
        if data.Length < 20 + len then None
        else
            let txId = data.[8 .. 19]
            let attrs = ResizeArray<Attr>()
            let mutable off = 20
            let stop = 20 + len
            while off + 4 <= stop do
                let at = (uint16 data.[off] <<< 8) ||| uint16 data.[off + 1]
                let al = (int data.[off + 2] <<< 8) ||| int data.[off + 3]
                if off + 4 + al > data.Length then off <- stop
                else
                    let v = ReadOnlySpan(data, off + 4, al)
                    let attr =
                        if   at = aRealm    then Realm (Encoding.UTF8.GetString(v))
                        elif at = aNonce    then Nonce (Encoding.UTF8.GetString(v))
                        elif at = aUsername then Username (Encoding.UTF8.GetString(v))
                        elif at = aSoftware then Software (Encoding.UTF8.GetString(v))
                        elif at = aData     then Data (v.ToArray())
                        elif at = aXorRelayedAddress then XorRelayedAddress (xorEndpoint txId v)
                        elif at = aXorPeerAddress    then XorPeerAddress (xorEndpoint txId v)
                        elif at = aXorMappedAddress  then XorMappedAddress (xorEndpoint txId v)
                        elif at = aLifetime && al >= 4 then
                            Lifetime ((uint32 v.[0] <<< 24) ||| (uint32 v.[1] <<< 16) ||| (uint32 v.[2] <<< 8) ||| uint32 v.[3])
                        elif at = aErrorCode && al >= 4 then
                            let code = int v.[2] * 100 + int v.[3]
                            let reason = if al > 4 then Encoding.UTF8.GetString(v.Slice(4)) else ""
                            ErrorCode (code, reason)
                        else Raw (at, v.ToArray())
                    attrs.Add attr
                    off <- off + 4 + al + ((4 - (al % 4)) % 4)
            Some { Type = typ; TransactionId = txId; Attrs = List.ofSeq attrs }

let tryFind (pick: Attr -> 'a option) (msg: Msg) : 'a option =
    msg.Attrs |> List.tryPick pick

/// True for STUN/TURN-framed packets (first two bits zero + magic cookie).
let looksLikeStun (data: byte[]) : bool =
    data.Length >= 20
    && (data.[0] &&& 0xC0uy) = 0uy
    && data.[4] = 0x21uy && data.[5] = 0x12uy && data.[6] = 0xA4uy && data.[7] = 0x42uy
