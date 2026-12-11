# The DERP relay client

Authenticate to a relay over an upgraded connection, then send packets to peer keys and receive packets with their source keys.

## Overview

``Client`` drives one DERP session over the inbound stream and outbound writer that ``HTTPTransport/withConnection(to:serverName:trustRoots:clock:timeout:_:)`` lends (<doc:DERPConnection>). It combines the synchronous pieces of the `DERP` target: the handshake state machine (<doc:/documentation/DERP/DERPHandshake>) and the packet codec (<doc:/documentation/DERP/DERPPackets>).

## Connecting

``Client/connect(inbound:outbound:keyPair:)`` reads until it has the server greeting, writes ClientInfo and returns as soon as that write succeeds. The caller may send packets immediately; ServerInfo is authenticated later, inside ``Client/receive()``, and exposed through ``Client/serverInfo``. Any bytes that arrived with the greeting are kept for the receive loop.

## Receiving

``Client/receive()`` returns the next peer packet as a ``/DERP/ReceivedPacket``. While waiting it:

- authenticates each ServerInfo frame and replaces ``Client/serverInfo``;
- answers each ping through the same ``Client/sender`` that application sends use, so a pong is always a whole frame;
- skips keepalives, peer notifications, pongs, short packets and pings, and unknown types.

``Client/receiveAvailable()`` returns every packet that is already decodable, waiting only when there is none. Draining all frames from one TLS read lets a caller cross into its actor once per read rather than once per packet. A batch ends before a ping, so its packets are delivered before the pong is written, as Go's frame-at-a-time loop delivers them. Packets decoded before a receive failure are returned first; the next call reports the failure.

EOF, a truncated frame at EOF, an oversized frame, a ServerInfo that fails authentication or decoding, an I/O error and cancellation all become a typed ``/DERP/ClientError``; a ServerInfo frame shorter than its nonce and tag is one such failure. The first failure is *latched*: it fails the handshake, and every later receive throws the same error, so a caller can never read past a corrupt or unauthenticated stream.

## Ownership and concurrency

``Client`` is `~Copyable` and is the sole owner of the inbound iterator, the handshake and its key, and the receive buffer. `receive()` is `mutating`, so the compiler requires exclusive access for the whole suspended call; two tasks cannot drive the same iterator. Sending goes through ``Client/sender``, a `Sendable` handle that structured child tasks can use while the parent receives. There are no detached tasks and no locks around the stream halves.

Rust splits the stream into read and write halves, each behind a Tokio mutex, copies each decoded frame into a `Vec` and then copies the payload again into a packet buffer. Swift keeps NIO's owned `ByteBuffer` values across suspension points, since a borrowed `Span` cannot survive an `await`, and borrows spans from them only inside synchronous parsing.

Between reads the client adopts the new NIO buffer directly when nothing is partially buffered; otherwise it discards the consumed prefix and appends. Retained packets stay valid through NIO's copy-on-write. It reads with `next(isolation: #isolation)`, the standard `AsyncIteratorProtocol` entry point that runs the iterator in the caller's isolation. Calling NIO's older `next()` on the stored iterator fails Swift 6.4's strict concurrency checking, and no setting is relaxed to allow it.

The client adds no timers. Callers bound the handshake and other operations by racing structured work against an injected clock and cancelling the loser; cancellation wakes a suspended receive. Closing the transport scope closes the connection and invalidates the sender.

## Reference behavior

The client's acceptance rules are the `DERP` target's: Go's frame limits and unknown-type tolerance (D1), Go's send readiness and repeated ServerInfo (D4), and Rust's packet-only receive API with Go's handling of short and control frames (D6). The Rust reference is tailscale-rs v0.7.1, `crates/net/underlay/ts_derp/src/client.rs`, which has no tests to port; the Go wire authority is the `tailscale.com` module pinned in `Validation/Interop/GoDERP/go.mod`. Server rate values are recorded but not enforced, as in the Rust client.

## Live interop

`scripts/interop/live.py run derp` needs no tailnet credentials. It builds the Swift probe and the pinned stock Go `derper` serially, creates a one-day private CA and a `localhost` certificate, and runs `derper` on an ephemeral loopback port with STUN and the extra HTTP listener disabled. Go is never built into or linked by a Swift target.

1. **Swift to Swift.** Each client first sends a packet to itself; receiving it and authenticating ServerInfo proves that the server has registered that client. An `AsyncStream` barrier then releases both peers, so no sleep is needed to order registration.
2. **Swift to Go.** The Go peer uses stock `derphttp.Client` with full TLS verification against the same CA, and writes a readiness file only after authenticating ServerInfo.

Each direction carries 21 packets: sizes 0, 1, 64, 1,420 and 65,536, then sixteen of 257 bytes, with byte patterns that encode the direction and index. Both ends check the source key, length, order and every byte, and Swift sends from structured child tasks while receiving. Swift sends a final acknowledgement so the Go process cannot succeed before Swift has checked every reply. Both processes have deadlines, and the script stops its children on failure. The fixed private keys are public test material.

Stock `tlsdial` verifies against the system root pool rather than a `tls.Config.RootCAs` value, so the script sets `SSL_CERT_FILE` for the Go peer process only. Its certificate and hostname checks still run, and no system trust store is modified.

## Validation

`ClientTests` in `Tests/DERPTests` cover a fragmented greeting, early sends, authenticated and repeated ServerInfo, controls, coalesced packets, terminal EOF and framing errors, authentication failure before later peer data, concurrent producers, cancellation and batched receives and writes. `scripts/checks/check-ownership.py derp` also compiles probes that accept borrowing a payload from a live packet and reject copying the client and returning a payload borrow after consuming its packet.

```sh
scripts/validation-swift.py test --no-parallel --filter DERPTests
scripts/checks/check-ownership.py derp
scripts/interop/live.py run derp
scripts/interop/live.py run derp --binary PATH_TO_DERPInterop
```

The second form reuses an existing, for example sanitizer-instrumented, probe executable. Run either in the bounded resource scope required for builds.
