# Exchanging authenticated Disco messages

Accept Disco messages only from configured peers, answer Pings over UDP and DERP, and turn solicited Pongs into evidence for path discovery.

## Overview

Disco is Tailscale's path-discovery protocol. Its three messages are Ping, Pong and CallMeMaybe ("I am reachable at these endpoints, ping me"). Each is sealed in a NaCl box whose clear header names the sender's Disco public key. The codec and the box live in the `Disco` target. This target connects them to configured peer state: the exchange is owned by ``PeerRuntime`` and runs in the same actor as network-map replacement.

The header key says who claims to have sent a packet; it is not proof. A packet is believed only after the runtime finds a configured peer with that key and the box opens with the local private key.

## Admitting a packet

`receiveDisco(_:from:udpTransport:)` handles one packet and `receiveDisco(_:udpTransport:)` a classified dataplane batch. Each packet goes through these steps, and any failure is a typed `DiscoExchangeError`:

1. Parse the header and look up the sender's Disco key in the peer database. An unknown key is rejected with `unknownPeer` before any cryptography.
2. For a packet that arrived through DERP, the relay's sender node key must be the same peer's node key; otherwise `wrongPeer`.
3. Open the box with the peer's cached agreement, then decode the message. The X25519 agreement with a configured peer's Disco key is computed the first time that peer is admitted and reused afterwards (DX3), so a forged box naming a known peer costs only the symmetric check.

In a batch, a rejected packet is recorded in `rejected` and its valid siblings are still processed. Geneve metadata never supplies identity. A Ping's claimed node key is never treated as identity either: replies always go to the authenticated Disco key.

Every authenticated packet that arrived over UDP also records its source as an observation, including unsolicited and late messages. Path discovery uses these as candidate endpoints; see <doc:DirectPaths>.

## Handling each message

| Message | Arrived over | Response |
| --- | --- | --- |
| Ping | UDP | Pong on the incoming transport to the sender's address, echoing the transaction ID, with the observed UDP source address and port |
| Ping | DERP | Pong on the same relay transport, echoing the transaction ID, with source `127.3.3.40:<receiving region>`; see <doc:AuthenticatedDisco#Pings-received-over-DERP> |
| Pong | UDP | Completes a pending probe or application ping if it matches; never generates a packet |
| Pong | DERP | Answers a matching application ping; never path-discovery evidence, and a matching probe stays pending (DX4) |
| CallMeMaybe | DERP | One untracked Ping, with a fresh transaction ID, to each distinct advertised endpoint over UDP, skipping IPv6 link-local addresses and stopping after 64 |
| CallMeMaybe | UDP | Ignored |
| Other types | Either | Ignored |

CallMeMaybe assistance Pings are untracked, as in Rust's Disco responder: they create no pending probe and install no path. Their replies arrive as ordinary authenticated observations. Unsupported or malformed CallMeMaybe bodies decode to an empty list under the Go receive policy in the `Disco` target.

An `fe80::/10` endpoint is never pinged: a link-local address means nothing without the sender's interface scope. A repeated endpoint is pinged once. At most 64 endpoints are pinged per message; real advertisements list a few, but one relayed 64 KiB message can carry about 3,600 endpoints and would otherwise make the node send that many Pings.

A repeated UDP Ping transaction from the same source gets no second Pong, as with Go's `lastGotPingTxID`. The latest transaction is remembered for at most 100 sources per peer; when that table is full, sources older than 30 seconds are forgotten first, and a further source is answered but not remembered (DX5). Relayed Pings and CallMeMaybe have no replay cache, and only solicited Pong transactions are consumed, once.

## Probing and matching Pongs

`makeDiscoPing(to:endpoint:)` seals a Ping and records its peer, endpoint, transaction ID and send time on the injected clock before the caller performs any I/O. Path discovery also attaches its round and a deadline.

A Pong completes a probe only when its transaction is pending for the same authenticated peer. A replayed Pong, another peer's transaction, or a Pong after the probe's deadline yields no result. A newer probe to the same peer and endpoint replaces the older transaction. A reply may come from a different address than the one probed, as Rust permits; the resulting `DiscoPong` keeps the probed endpoint, the incoming transport, the elapsed time and the address the peer reports seeing. Only a Pong that arrived over UDP proves a UDP path: a discovery Pong relayed over DERP is ignored and its probe stays pending, so the genuine UDP reply still counts (DX4).

`makeCallMeMaybe(to:endpoints:)` seals a CallMeMaybe, which the caller sends on the peer's DERP route, never on a direct path.

## Pings received over DERP

A `tailscale ping` from a Go node sends Disco Pings through DERP when no direct path exists, and needs a Pong back on that relay. The runtime answers a configured peer's authenticated DERP Ping on the same receiving relay transport. The Pong's source is Go's synthetic endpoint `127.3.3.40:<region>`, where the region is found from the receiving transport in the current transport-to-region map, never from the peer's home region or a field in the Ping.

- An unknown, removed or zero region, or one larger than 65,535, gives no source, and the Ping gets no reply.
- The synthetic address identifies a relay route, not the peer's UDP endpoint, so it is never recorded as a direct-path observation.
- Authentication, node-key checks, malformed-input handling and UDP behavior are unchanged.

This is a bounded departure from Rust (D10 below). It does not permit new discovery protocols or UDP-relay features.

## Disco keys advertised in the tunnel

Control delivers each peer's disco key, but after a peer restarts with a new key its peers would only learn it from control's next map, and until then cannot authenticate its disco messages. Go v1.106 nodes (capability version 144) also announce their key inside the tunnel. Swift does the same:

- **Sending.** Each peer's tunnel configuration carries a 53- or 73-byte TSMP packet (IP protocol 99, then `a` and the 32 key bytes) from this node's first address in the family of the peer's first address, to that address. The tunnel encrypts it under every newly established session, before queued data: when the initiator consumes the handshake response, and when the responder's session is confirmed. It is never sent to a WireGuard-only peer and never starts a handshake.
- **Receiving.** After decryption, a packet whose source the sending peer owns and that parses as an advertisement is consumed before the packet filter and never delivered. A non-zero key is applied; a zero key is ignored.
- **Two keys per peer.** `PeerDiscoKeys` keeps the key from control, the key from TSMP and which one is active, with Go's rules: a new TSMP key becomes active; control's change while the TSMP key is active keeps it, unless the TSMP key was the retired control key (a restart); an authenticated message under the inactive key makes that key active. Both keys find the peer for incoming disco messages.
- **Changing the active key.** The peer's outstanding probes are dropped and discovery runs again at once. The selected direct path stays, but is untrusted: every packet to that peer also goes to its DERP relay until a Pong under the new key arrives, as Go sends to `bestAddr` and DERP until `trustBestAddrUntil` is refreshed. D13 trust still withdraws a path that never answers.

The same check before the filter answers TSMP pings (`tailscale ping --tsmp`): a request from the peer that owns its source address gets a pong through the tunnel with the addresses swapped, the identification inverted and the 8 request bytes echoed, as Go's `injectOutboundPong` builds it (DX7). This node serves no peer API, so the pong's port is 0. The ping is never delivered to the stack.

Only nodes on a control plane advertise and apply keys. Tailcat derives its disco keys from its node keys and keeps the classic behavior; both drop the advertisements they receive.

### DX8: Low-order Disco key admission

A low-order X25519 Disco public key produces a predictable agreement. The peer database ignores low-order TSMP advertisements and keeps the last valid identity. When control supplies a nonzero low-order key, the database removes both the control and TSMP identities and refuses TSMP replacements while the control key remains invalid. The runtime discards pending discovery probes, cached agreements and the selected direct path. An otherwise authorized WireGuard peer keeps its DERP route when that route is available. A later valid control key makes the peer eligible for discovery again. An absent control key retains its existing meaning.

[Go `c896e0c`](https://github.com/tailscale/tailscale/commit/c896e0c27a398694b44843ec2c86ec971307eb63) also refuses low-order keys, but an invalid control key removes the peer from its transport endpoint table, including the relay path. Swift preserves relay traffic authenticated by the independent WireGuard identity. Pinned tailscale-rs v0.7.1 uses the control-provided Disco key without a low-order admission check and has no TSMP equivalent.

## Ownership and isolation

`configureDisco(key:)` moves the only `DiscoKeyPair` into the actor's noncopyable exchange. Sealing and opening borrow it; replacing the key or stopping the runtime destroys the old owner through the existing secret-cleanup path and drops every pending transaction and cached agreement. Removing a peer, or changing its key, endpoints or routes, clears that peer's transactions, and the same network map destroys its cached agreement and remembered Ping sources. Optional chaining mutates the optional noncopyable exchange in place.

Peer lookup, authentication, transaction changes and result construction contain no suspension point. A transaction is a 12-byte inline value. Two dictionaries index pending transactions and the current transaction per peer and endpoint; Rust's path discoverer keeps similar maps, without the Kameo bus or Tokio tasks here.

Borrowed spans stay inside synchronous helpers, and packets keep unique ownership. Encoding writes into owned staging bytes, the box returns a sealed array, and that is copied into a `Tunnel.Packet` with framing room. The asynchronous I/O boundary uses owned NIO buffers. No zero-allocation claim is made for the composed exchange.

## Reference behavior

The exchange adapts tailscale-rs `ts_runtime::{disco, dataplane, path_discoverer}` at tailscale-rs v0.7.1; those modules have no unit tests to port. Go v1.90.0 is the wire authority.

- **DX1, configured-peer admission.** Swift follows Go `magicsock.Conn.handleDiscoMessage`: an unknown Disco key is discarded before cryptography. Rust's responder can answer without a configured peer, although its path discoverer associates results with a configured key. Several peers can hold one Disco key, as in Go's `peerMap.nodesOfDisco`: one device shared into the tailnet, or one device on which a user switched accounts. A message under a shared key is opened once and handled as Go handles it. A relayed message belongs to the owner that relayed it, and to no one if the relay holds no such key. A UDP Ping makes its source a candidate for every owner, and its node-key field picks the owner that answers only if that node holds the key (Go's `unambiguousNodeKeyOfPingLocked`). A Pong goes to the owner whose Ping it answers. A key with one owner keeps Rust's and Go's single mapping, and a Ping's node-key field never names a peer that does not hold the authenticated key.
- **DX2, CallMeMaybe endpoint selection.** Rust's responder pings every advertised endpoint, duplicates and link-local addresses included. Go `endpoint.handleCallMeMaybe` (tailscale.com v1.104.5 `endpoint.go`) skips IPv6 link-local endpoints and pings each endpoint once. Swift follows Go and additionally stops after 64 endpoints; neither reference has a cap.
- **DX3, cached agreements.** Rust's `ts_disco_protocol` builds a `SalsaBox` (X25519 and HSalsa20) for every packet (`packet.rs:194, 335` at the pin above). Go caches `key.DiscoShared` per peer Disco key (`discoInfoForKnownPeerLocked`, `magicsock.go:2728` at v1.104.5), opens with it only after admitting the sender, and drops it when no peer uses the key (`:3211`, `:3411`, `:4602`) or the local key changes (`:1261`). Swift follows Go, but caches the X25519 result in the existing erasing `SharedSecret` owner rather than Go's HSalsa20 output, so no new secret container is needed; HSalsa20 still runs per packet. Entries exist only for admitted, configured keys: each network map destroys those of removed or rekeyed peers, and replacing the local key or stopping the runtime destroys them all. A forged box naming a known peer now costs about 1 µs instead of about 70 µs. Not a wire difference.
- **DX4, DERP-received Pongs.** Rust `PeerPd` (`path_discoverer.rs:541-583`) counts a matching Pong as a success on whatever transport it arrived. Go `endpoint.handlePongConnLocked` (`endpoint.go:1929`, v1.104.5) sets `isDerp` and skips endpoint state, best-address and trust updates for a DERP-received Pong (`:1955`, `:1992`). Swift follows Go: such a Pong never feeds path selection, D12 adoption or D13 trust. Unlike Go it does not consume the probe, because Swift's application pings use a separate table; application ping replies over DERP are unchanged. A UDP Pong from another source still counts for the probed endpoint, as in both references. Before the change, a relayed Pong installed a route with the DERP transport and a UDP endpoint, and a relay replaying captured Pongs could keep a dead UDP path trusted.
- **DX5, repeated Pings and bounded sources.** Rust answers every Ping. Go suppresses a repeated Ping transaction from one source (`addCandidateEndpoint`, `endpoint.go:1810-1823`; `magicsock.go:2631`) and prunes stale runtime candidates only after a peer has more than 100. Swift adopts the suppression with a hard 100-source bound per peer; see <doc:DirectPaths#DX5-bounded-candidates>.
- **DX6, disco keys advertised over TSMP.** tailscale-rs has no TSMP. Go v1.106 sends `TSMPDiscoKeyAdvertisement` as wireguard-go's priority message on every session establishment (`PriorityMessageForPeer`, `SendPriorityMessage`), consumes received ones in `tstun` before the filter, and keeps a control and a TSMP key per endpoint (`updateDiscoKey`, `updateTSMPDiscoKey`, `checkAndUpdateDiscoKey`, `changedActiveDiscoLocked`). Swift follows Go, including the DERP copies while the path is untrusted. One choice differs: any Pong under the new key restores trust, where Go requires one for `bestAddr`; a better endpoint replaces the selected path at the round's boundary. Go's outbound check that drops TSMP an operating system sends has no counterpart: the userspace stack cannot emit TSMP.
- **DX7, TSMP pings.** tailscale-rs has no TSMP. Go's `tstun` answers a TSMP ping before the packet filter (`filterPacketInboundFromWireGuard`, `injectOutboundPong`). Swift follows Go, with a peer API port of 0. Swift does not send TSMP pings itself.
- **D10, Pings received over DERP.** Rust `Disco::handle` requires `msg.sender.as_udp()` in its Ping branch and returns without replying for a DERP sender. Go `Conn.handlePingLocked` (`wgengine/magicsock/magicsock.go`, line 2490 at the pin above) replies to a known peer over the incoming DERP route, echoing the transaction ID with source `127.3.3.40:<region ID>`. Swift follows Go within the bounds above. Rust's intent is unconfirmed: the guard dates to the initial "runtime: disco actor" commit `6b55ab2c6f8d0c85194a5c45a11cea83e9c54a52` (authored 2026-07-21), and the next commit, `bfc79d7a4eb559cc538a336315b6eb32b2f8498a`, added outgoing DERP Disco delivery without changing it. Neither explains a policy or marks the case as future work, so calling it either deliberate or a bug claims more than is known. The question for the Rust team is whether rejecting DERP-origin Pings is intentional, given that it breaks the default `tailscale ping` relay diagnostic. No report has been sent upstream.

The D10 reference result is reproduced by appending `scripts/runtime/DiscoRelayPingProbe.rs` to a verbatim copy of the pinned `disco.rs`. It delivers one authenticated Ping through UDP and DERP origins to the real actor and checks bus publications with FIFO barriers: UDP yields one decryptable Pong with the matching transaction and source; DERP yields nothing. Both reference checkouts stay unchanged.

```sh
python3 scripts/references/rust-probes.py disco-relay-ping
```

Against a hosted tailnet, official Go `tailscale ping` reaches a Swift node over DERP and receives Pongs in debug, release, AddressSanitizer and ThreadSanitizer builds. With the Rust-matching handler, all four Pings authenticated, Swift sent no replies and both Go commands timed out.

## Validation

- `DiscoExchangeTests` covers the per-peer agreement cache and its release on removal, rekey, key replacement and shutdown (DX3), relayed discovery Pongs (DX4), repeated-Ping suppression and its bound (DX5), UDP Ping and Pong, legacy Pings, identity checks, CallMeMaybe assistance with link-local, duplicate and count limits, exactly-once transaction matching on the injected clock, and hostile batches, and retains silence for a Ping arriving on an unmapped relay transport. The original three authenticated protocol round trips stay in `DiscoTests`.
- `TSMPDiscoKeyAdvertisementTests` ports Go's `TestTSMPDiscoKeyAdvertisementMarshal` bytes and `TestTSMPDisco`; `PeerDiscoKeysTests` ports `TestUpdateDiscoKey`, `TestUpdateTSMPDiscoKey` and `TestSawDiscoKey` (its CAS-retry case has no counterpart in an actor); `PeerDatabaseDiscoKeyTests` ports the four magicsock peer-map tests; `EstablishmentMessageTests` checks both establishment points, ordering and rekeys; `UnderlayRouterTests` checks the DERP copies; `DiscoKeyAdvertisementIntegrationTests` runs two runtimes through real sessions, including zero-key, spoofed-source and disabled cases (DX6).
- Hosted check, 2026-12-03 (DX6): a Swift node (the Hummingbird demo) and a userspace Go v1.106.3 `tailscaled` on one Linux VM, both on the hosted control plane. After the first session Go's `magicsock_tsmp_disco_key_advertisement_received` and `_applied` counted Swift's advertisement and `_sent` counted its own; the handshake was classic, as Swift advertises 130. Restarting the Go daemon with its state (same node key, new disco key `d:4490…` to `d:2199…`) gave a direct Pong from the Swift node 0.79 s after start, before any TSMP: hosted control had already delivered the new key. The next session exchanged advertisements again, and `curl` through the tunnel fetched the demo's HTTPS `/health` with a publicly issued certificate. The run did not show a case where TSMP arrives before control.
- `RelayPingTests` checks relay Pongs for regions 1, 21 and 65,535 with normal and legacy Pings; region removal, replacement and invalid mappings; unknown senders, wrong relay identities and tampering; and a batch mixing a valid relay Ping with hostile input.
- `python3 scripts/interop/live.py run disco-exchange` runs the opt-in `DiscoExchangeLiveTests` against a local stock Go DERP server and Go UDP peer built from `Validation/Interop/GoDERP`, with a private test CA. CallMeMaybe goes both ways over DERP; assistance and explicit probes go over UDP; the Go side independently verifies Swift's CallMeMaybe, the relay Pong's transaction and region, both UDP Pings and the UDP Pong, and a tampered packet is rejected. Add `--asan` or `--tsan`, and `--skip-build` to reuse the current validation cache. Ordinary test runs leave the live test disabled.
- `python3 scripts/interop/live.py run hosted-ping` runs the credential-gated hosted check; see the acceptance file above.
