# Rbt.WebRtc

A WebRTC transport toolkit in F# (net10.0). It is the transport half of what used
to be `sfu`: enough to terminate a WebRTC peer connection from a server process,
send and receive RTP, and run congestion control. It is **not** a libwebrtc
replacement.

## What is in it

One packable project, `Rbt.WebRtc` (package id `Rbt.WebRtc`, version 0.1.0):

| Namespace | Contents |
|---|---|
| `Rbt.WebRtc` | core types (`Ssrc`, `MediaKind`, `Codec`, `DtlsFingerprint`, `WebRtcError`), `WebRtcLog` logging hook |
| `Rbt.WebRtc.Rtp` | RTP/RTCP packet types and parsers (SR/RR/NACK/PLI/REMB/TWCC), VP8 and H.264 depacketizers |
| `Rbt.WebRtc.Stun` / `.Ice` / `.Turn` | STUN codec, ICE-lite binding handler, ICE agent, TURN client |
| `Rbt.WebRtc.Dtls` | DTLS-SRTP handshake (client and server) on BouncyCastle |
| `Rbt.WebRtc.Srtp` | SRTP/SRTCP key derivation, protect/unprotect |
| `Rbt.WebRtc.Sctp` | minimal SCTP association and DataChannel (DCEP) handling |
| `Rbt.WebRtc.Sdp` | SDP parse/generate (answer generation incl. simulcast/rid lines) |
| `Rbt.WebRtc.Transport` | UDP transport and STUN/DTLS/SRTP/SRTCP demultiplexer |
| `Rbt.WebRtc.Congestion` | GCC (trendline + AIMD) estimator |
| `Rbt.WebRtc.Peer` | `WebRtcPeer`: one peer connection (ICE-lite, DTLS-SRTP, SCTP, TWCC/GCC, NACK resend) |

Logging: the library has no logging dependency. Set `WebRtcLog.sink` to forward
messages to your logger; the default discards them.

DTLS: all BouncyCastle use is confined to `Dtls/` (`BouncyCastle.Cryptography`
is the only package dependency). Post-handshake application data goes through the
BC-free `IDtlsTransport` interface, so a replacement implementation (e.g. rbt-tls)
needs to provide `DtlsSession`/`DtlsClientSession`, `DtlsCertificate` and
`DtlsKeys`.

## Gaps

- ICE-lite plus a basic agent and TURN client; no trickle/restart handling, no TCP candidates.
- Server-side DTLS role only is exercised by `WebRtcPeer`.
- No media engine: no codecs, jitter buffer, or decoders. Only H.264/VP8 *de*packetizers
  exist; there are no packetizers (the consumer, e.g. Rbt.Composit, ships its own H.264 one).
- SCTP is minimal (no congestion control, partial reliability or fragmentation handling to spec).
- Tests are ported from the original sfu scripts (GCC, SRTCP/REMB roundtrip, TWCC); no interop test suite.

## Build and test

```sh
dotnet build -c Release
dotnet test tests -c Release
```
