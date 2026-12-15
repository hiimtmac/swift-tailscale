# The multi-peer endpoint

Route WireGuard packets between many peers' handshakes and sessions, queue traffic while keys are missing, and decide which datagrams to accept.

## Overview

``Endpoint`` is the protocol engine for one node. It owns the node's private key and one ``Peer`` per configured peer, each with its own ``Handshake``, ``Session`` and backlog queue. The caller hands it plaintext to send or datagrams that arrived, and gets back an ``EndpointOutput``: packets to send to peers (`toPeers`) and decrypted packets to deliver locally (`toLocal`), each tagged with a ``PeerID``. The endpoint does no I/O, learns no addresses and never sleeps; the caller maps peers to socket addresses and calls ``Endpoint/dispatchEvents(unixTime:)`` when ``Endpoint/nextDispatchRange`` comes due (see <doc:TunnelTimers>). Sending, receiving and dispatching take the current Unix time, which is used only for handshake timestamps.

## Sending

``Endpoint/send(to:packets:unixTime:)`` encrypts each packet with the peer's current session. If there is no usable session, including one that expires in the middle of a batch, the packet joins the peer's queue and the endpoint starts a handshake unless one is already running.

The queue keeps the newest 1,024 packets in arrival order and drops the oldest beyond that. When a handshake completes, the initiator sends the whole backlog at once, or a single empty transport packet if the backlog is empty, because the responder needs one authenticated packet to confirm. A responder sends its backlog after that confirming packet arrives. Handshake failure, expiry of a tentative session and a peer key for which no handshake can start clear the queue.

## Receiving

``Endpoint/receive(_:unixTime:from:)`` takes a batch of datagrams from one underlay sender. Each passes the receive gate below, then:

- initiations are handled first, in order: MAC1 is verified, the under-load guard (W8) may answer with a cookie or drop the initiation, and otherwise the endpoint decrypts the sender's static key, finds that peer, authenticates the rest with the peer's cached static-static agreement (<doc:WireGuardHandshake>) and responds;
- every other message is grouped by receiver session ID; within a group, responses and cookie replies are handled before transport data;
- the peer's keepalive timer is armed once per group if any of the group's transport packets authenticated, including groups that contained only empty keepalives.

A single-datagram batch skips the grouping structures and takes the same steps directly. Anything that fails to parse, authenticate, match a peer or pass replay checks is dropped silently, as in Rust; the caller learns nothing about why.

## Receive gate

Before parsing for receipt, the endpoint requires:

- the three reserved bytes after the type are zero, and
- a transport message is at least 32 bytes: header plus authentication tag.

A message that fails either check is dropped. Transport headers are not covered by the AEAD, so the reserved bytes would otherwise be unauthenticated. The structural parser in <doc:WireGuardMessages> deliberately accepts both cases; only this gate rejects them. Receiver ID zero is also ignored, because zero is the initiation bucket in the reference dispatcher.

## Session IDs

Each handshake attempt gets a random nonzero `UInt32` that no live session or pending handshake already uses. A peer can own three IDs at once: its current session's, its previous session's and its pending handshake's. After every operation on a peer, the endpoint compares those three with what it had registered and removes or adds dictionary entries to match. Removing a peer removes all of its IDs, queued packets, keys and timers. IDs are routing labels: their unpredictability is not a substitute for authentication.

## Peers and keys

``Endpoint/upsertPeer(_:)`` adds or updates a ``PeerConfig``: an ID, a node public key and a preshared key. Node keys must be unique across peers; the caller resolves duplicate control input first, and a collision is a precondition failure. If a peer's key changes, the endpoint replaces the whole peer, dropping its handshake, cookie, sessions and queue, because all of them belong to the old identity.

If a handshake with a peer cannot even start, for example because its key is a low-order point that checked X25519 rejects, only that peer fails: its queue is cleared and a later send tries again. Other peers in the same call are unaffected.

## Ownership and storage

Rust keeps peers in a `HashMap` and lets session handles share an `Arc<Mutex<…>>` ID map that they clean up on destruction. ``Endpoint`` is `~Copyable` and owned by one task, so it stores peers in a `UniqueArray`, finds them through plain dictionaries keyed by ``PeerID`` and `NodePublicKey`, and reconciles IDs explicitly instead of through destructors; no locks or weak references are needed. Removing a peer shifts later peers down and updates their indices.

``Packet`` uniquely owns a `UniqueArray<UInt8>` and a visible range, with 16 bytes reserved on each side for the WireGuard header and tag. Encryption widens the range to include them; decryption narrows it to the plaintext without moving bytes. Its `bytes` span borrows the storage and cannot outlive the packet. Packets, sessions and outputs cannot be copied implicitly. `Packet/resize(to:)` zeroes any newly exposed bytes, so growing a packet never reveals old plaintext or tags.

Swift 6.4 rejects some chained lifetime-dependent accesses through a collection subscript, so receive parsing happens in a method that borrows one packet and returns an owned ``Message``. No lifetime override is used.

## Reference behavior

The endpoint follows the pinned tailscale-rs v0.7.1 `ts_tunnel` crate (`crates/net/protocol/ts_tunnel/src/{endpoint,queue,ids,config}.rs`), except:

**W3 — reserved bytes and short transport.** Swift applies the receive gate above. Rust's endpoint dispatches on the first byte only and accepts nonzero reserved bytes; Go (`tailscale/wireguard-go` `v0.0.0-20260904160635-24b5b6917431`, `device/receive.go`) switches on the whole little-endian 32-bit type word and requires 32 transport bytes. Swift follows Go at the endpoint and keeps Rust's lenient structural parser. A parser accepting a header is not evidence that either implementation accepts an unauthenticated packet.

**W5 — node-key rotation.** Swift rebuilds a peer whose node key changes, as wireguard-go removes and recreates it. Rust updates the configuration but its `cookie_sender` and handshake keep the old key. Copying that structure left a rekeyed peer unreachable: initiations were built for the old identity and responses from the new key failed as `wrongPeer`. Separately, Rust's initiation cannot fail, while checked X25519 here rejects a low-order peer key; Swift confines that failure to the one peer so a single bad netmap entry cannot stop the node.

**W7 — handshake queue size.** Swift queues up to 1,024 packets per peer while a handshake is pending; Rust keeps 32. In a 96-connection burst some SYNs waited for a session in the 32-packet queue, which dropped the oldest (6 of 38 in one instrumented run), and each lost SYN waited 1–7 s for TCP retransmission. wireguard-go stages up to 128 read batches of up to 128 packets (`QueueStagedSize = conn.IdealBatchSize`), so Go keeps such bursts. The queue still drops the oldest packets beyond its capacity and is cleared when an attempt fails. The worst case is about 1.4 MB per peer while a handshake is pending, and it adds up across peers: every peer with a pending handshake can hold a full queue at the same time. In the measured fixture, loss inside the Go peer still dominated, so this change did not improve the measured connection rate.

### W9: unanswered data

Swift starts a new handshake when data it sent gets no authenticated reply for 15 seconds, as wireguard-go's `newHandshake` timer does (`KeepaliveTimeout + RekeyTimeout`, `device/timers.go`). The pinned Rust tunnel has no such timer: a session that the peer no longer has, for example after the peer restarted with the same key, looks usable to the sender, so traffic stalled until the 120-second rekey. Tailcat's server-restart check found this.

The first data packet sent after any authenticated packet from the peer arms the timer, once per unanswered stretch, as Go arms it only when it is not pending. The dispatch window spans Go's 334 ms jitter. A decrypted transport packet (including a keepalive), a handshake response or a consumed initiation clears it. Keepalives and the empty handshake confirmation do not arm it, because Go arms only for non-keepalive sends. On expiry the peer initiates a handshake unless one is already in progress; the existing retry and expiry rules then apply. Go also clears the endpoint's cached source address, which has no counterpart here. `UnansweredDataTests` covers the timer, a reply cancelling it, keepalives not arming it and a restarted peer reached again. Timers keep epoch-relative `Deadline` offsets, so W9 adds no measurable cost.

### Under-load handshake defenses

**W8.** tailscale-rs runs Noise for every initiation whose MAC1 verifies, and MAC1's key derives from the node's public key, which every peer and anyone who learns the key can compute. Every non-Disco, non-STUN datagram from any UDP source or DERP sender reaches the endpoint, which runs on the same actor as transport data. A sender could therefore make the node pay Noise's two X25519 operations per forged packet and starve its data plane. wireguard-go defends this with cookies and a rate limiter (`device/receive.go`, `cookie.go`, `ratelimiter.go` at the revision tailscale.com v1.104.5 pins); Swift follows it:

- The batch's underlay sender (``HandshakeSource``: a UDP address and port, or a DERP sender's node key) reaches the endpoint; `DataPlane` supplies it and sends cookie replies back to it, never to a configured peer.
- 128 MAC1-valid initiations within one second put the endpoint under load for one second. wireguard-go's trigger is 128 initiations queued for its handshake workers; this endpoint processes initiations synchronously, so the same count per second stands in for that queue.
- Under load an initiation needs a MAC2 made with a cookie bound to its source. Without one it receives an encrypted cookie reply (the secret rotates every 120 seconds) and is not processed. With one, its host (the address without the port, or the relay key) gets a token bucket of 20 per second with a burst of five. Idle buckets are swept after a second.
- Without load nothing changes, except that a nonzero MAC2 is ignored instead of rejected (``MACReceiver``).

`HandshakeGuardTests.swift` ports wireguard-go's `TestRatelimiter` sequence and covers the threshold, cookie binding to address and port, the end of load, secret expiry and a flooded endpoint completing a real initiator's MAC2 retry. `tunnelEndpoint.initiationFlood1024` measures the cost of a forged burst of 1,024 initiations with valid MACs and garbage Noise bodies: the defenses cut it from 79 ms to 14 ms and from 19,465 to 5,812 allocations, because after the first 127 initiations the endpoint is under load and answers with cookie replies instead of paying for a Diffie-Hellman each time. `TunnelIO.UDPDriver`, a single-peer validation driver, does not supply its sender, so all its senders share one cookie binding and budget under load, and its cookie replies are not sent.

Keepalive scheduling follows Rust (W4) with the expiry correction W6; see <doc:TunnelTimers#Reference-behavior>. The Go timestamp and replay policies apply unchanged (W1, W2).

## Validation

`EndpointTests.swift` ports all six `ts_tunnel::endpoint::tests` paths with their original packets and times. `EndpointSafetyTests.swift` adds queue overflow, the receive gate, truncated tags, replay after tentative promotion, late confirmation, peer and ID removal, retry ID replacement, node-key change (W5), a low-order key, malformed input and per-group keepalive scheduling; rejection, replay and malformed input run through both single-datagram and batched calls.

The live check runs a real `UDPDriver` from `TunnelIO` against Linux kernel WireGuard:

```sh
scripts/interop/live.py run wireguard
```

It builds `TunnelInterop`, creates a network namespace with `sudo unshare --net`, and configures a stock `wg` interface (`WG_TOOL` may name an unpacked CLI). As initiator it checks exact echoes of 60-, 256- and 1,420-byte IPv4 packets; as responder it answers a kernel ping on a fresh interface. Both roles require a nonzero kernel handshake time and transfer in both directions. The fixture keys are public test keys, and the namespace and key files are removed on exit. The probe drains deliveries in a separate child task while it submits replies, and waits for both the application and the driver to finish before cancelling its timeout, following the backpressure contract described in `TunnelIO`'s "UDP sockets and batching" article.

This validation is Linux arm64. It has not been repeated on macOS, Linux x86_64 or Android, and native crypto for Embedded and Wasm is not implemented.

`scripts/benchmarks/bench.py run tunnel-endpoint NEW_CANDIDATE` compares complete no-I/O establishments and round trips with the pinned Rust endpoint.

## Topics

### Endpoint

- ``Endpoint``
- ``EndpointOutput``
- ``PeerPacket``
- ``EndpointState``

### Peers

- ``Peer``
- ``PeerConfig``
- ``PeerID``

### Packets

- ``Packet``
