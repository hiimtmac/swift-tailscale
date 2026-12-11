# DERP packets and control frames

Address packets to a peer's public key, recognize the packets a relay delivers, and decide which other frames need an answer.

## Overview

Once the handshake (<doc:DERPHandshake>) permits sending, a DERP connection carries two kinds of traffic. *Packets* are opaque bytes addressed to another node's public key; the relay forwards them without interpreting them. The tunnel above supplies WireGuard-encrypted packets, so DERP packet framing adds no encryption of its own. *Control frames* (keepalives, pings, peer notifications and server updates) concern the connection itself.

``PacketCodec`` is the synchronous boundary between frames and packets, shared by the `DERPNative` client, tests and the fuzzer. ``PacketSender`` writes frames to the connection, and ``ReceivedPacket`` holds one delivered packet.

## Packet layouts

| Frame | Body |
| --- | --- |
| SendPacket, `0x04` | 32-byte destination node public key, then the packet |
| RecvPacket, `0x05` | 32-byte *source* node public key, then the packet |
| Ping, `0x12` | At least 8 bytes; the first 8 are echoed |
| Pong, `0x13` | The 8 bytes being answered |

## Sending

``PacketCodec/encode(to:payload:into:)`` accepts empty packets and packets up to ``PacketCodec/maximumPacketSize`` (65,536 bytes). A larger packet throws ``ClientError/packetTooLarge(_:)`` before any output is written. The key and payload are appended as the frame's two parts, so the packet is copied once, into the outgoing frame.

``PacketSender`` is a `Sendable` handle to the connection's NIO outbound writer, so several tasks can send while another receives:

- ``PacketSender/send(to:packet:)`` builds one complete frame in its own buffer and hands it to NIO in a single write, so concurrent senders and the receive loop's pong replies never interleave bytes within a frame.
- ``PacketSender/send(contentsOf:)`` encodes a batch of packets into one buffer and writes it once: one event-loop hop and flush, and usually one TLS record, for the whole batch. Go's client similarly buffers frames until its queue is empty.
- ``PacketSender/pong(_:)`` answers a ping.

A write suspends while NIO applies backpressure. The handle owns no socket: it is valid only inside the transport scope that created it, and closing that scope ends it. Cancellation before or during a write throws ``ClientError/cancelled``.

## Receiving

``PacketCodec/receive(_:)`` classifies one decoded frame as a ``PacketCodec/Action``:

| Frame | Action |
| --- | --- |
| RecvPacket with at least 32 bytes | `.packet`, with the source key and payload |
| Ping with at least 8 bytes | `.pong`, carrying the first 8 bytes |
| Short RecvPacket or Ping | `.ignore` |
| KeepAlive, PeerGone, PeerPresent, Pong, Health, Restarting and every other type, known or unknown | `.ignore` |

ServerInfo never reaches this function: the client routes it to the handshake, which authenticates it.

``ReceivedPacket`` keeps the source key as an inline value and an owned, copy-on-write share of the frame's storage. ``ReceivedPacket/payload`` lends a `Span<UInt8>` for synchronous use, and ``ReceivedPacket/payloadBuffer`` returns a `ByteBuffer` share for handing the payload across an `await` without copying. A packet stays valid after later receives and after the receive buffer is reused. As with frames, a small retained packet keeps its whole receive allocation alive; Rust instead copies every payload into its own buffer.

## Reference behavior

### D6: short packets, peer notifications and control frames

Swift keeps Rust's packet-only receive API, which skips keepalives and answers pings inline, and applies Go's rules for which frames are malformed or ignorable, so no server frame can crash the client or end the connection.

- **Rust** (tailscale-rs v0.7.1, `crates/net/underlay/ts_derp/src/client.rs` `recv_one` and `frame/body/peer_gone.rs`): a RecvPacket shorter than its 32-byte key, or a PeerGone shorter than its 33-byte key and reason, reaches `unwrap()` on a failed conversion, and an unknown PeerGone reason fails when it is logged. Other recognized control types are unexpected-frame errors; unknown type bytes already fail framing (D1, <doc:DERPFraming#Reference-behavior>).
- **Go** (tailscale v1.90.0, `derp/derp_client.go` `Recv`): drops short RecvPacket and PeerGone frames, accepts the legacy 32-byte PeerGone with a default reason and preserves unknown reasons. `Recv` returns Ping, Pong, Health, Restarting and other controls to its caller as typed messages; it does not send the pong itself.
- Both skip short pings and accept an 8-byte ping prefix with extensions.

This combines Rust's API shape with Go's acceptance rules; it is not a port of Go's typed control-message API.

### D1: packet size limit

The 65,536-byte send limit is Go's `MaxPacketSize`, which excludes the 32-byte key. Received frames are limited only by the 1 MiB frame limit, not by the send limit. Rust's generic 64 KiB body limit, which counts the key, has no separate packet check; see <doc:DERPFraming#Reference-behavior>.

## Validation

`PacketTests` and `ClientTests` in `Tests/DERPTests` cover packet layout and limits, retention across buffer reuse, short and extended controls, fragmented and coalesced input, concurrent producers and batch writes. The wire fuzzer checks packet source and payload extraction, ping echoes and the ignore policy against independent byte arithmetic. Fuzz inputs are capped at 65,535 bytes, so the maximum 65,536-byte sent packet is covered by the unit tests and the live interop run instead.

```sh
scripts/validation-swift.py test --no-parallel --filter DERPTests
scripts/fuzz-wire.sh --replay
scripts/benchmarks/bench.py run derp-packets NEW_CANDIDATE
```
