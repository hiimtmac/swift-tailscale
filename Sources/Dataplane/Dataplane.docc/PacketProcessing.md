# Processing packets through the dataplane

Route, encrypt, classify, authenticate and filter IP packets in one synchronous step that a single owner drives.

## Overview

A Tailscale node has two networks. The *overlay* is the logical IP network that applications see: tailnet addresses and accepted routes. The *underlay* is the real network that carries encrypted WireGuard datagrams between nodes, either directly over UDP or through a DERP relay. ``DataPlane`` sits between them. It combines the overlay routers, the WireGuard `Tunnel.Endpoint`, a source-ownership table and the packet filter, and it does no I/O: each call takes uniquely owned packets and returns batches grouped by where they must go next.

`DataPlane<C, Address, F>` is generic over its clock, the underlay endpoint type and the filter. The native runtime uses `ContinuousClock`, ``DiscoAddress`` and `BartFilter`; tests substitute a manual clock. `PeerRuntime` in `DataplaneNative` owns the value inside an actor and supplies the timers.

## Sending local packets

`processOutbound(_:unixTime:)` handles packets that local applications send:

1. The outbound overlay router looks up each destination address by longest prefix. The route either names a WireGuard peer, loops the packet back to a local overlay transport, or drops it. Packets without a parsable IPv4 or IPv6 destination are dropped.
2. Each peer's packets are zero-padded to a multiple of 16 bytes, the peer is recorded as active, and the tunnel encrypts the batch. Without a session the tunnel queues the plaintext and emits a handshake instead.
3. The outbound underlay router maps each peer to its current `UnderlayDestination`, a transport plus endpoint. Peers without one are dropped.

Loopback packets bypass encryption and the inbound filter.

## Receiving underlay packets

`processInbound(_:from:unixTime:)` takes datagrams from one underlay source:

1. ``PacketIdent`` classifies each datagram and any recognized Geneve prefix is removed. Disco and STUN packets are returned in ``ProtocolBatch`` values that keep the source and Geneve metadata; everything else goes to WireGuard.
2. WireGuard authenticates and decrypts. Handshake responses and keepalives it produces are routed back to peers.
3. Each decrypted packet is inspected with ``PacketInspection``. It is delivered only if its IP and transport headers parse, its declared length fits, the source address belongs to the authenticated peer by longest-prefix match in the source-ownership table, and it is either a reply (below) or the filter grants its protocol, destination address and port. Trailing padding is removed, and the inbound overlay router delivers it only to this node's own addresses and routes.

The relay envelope's node key is context for Disco and STUN; it never replaces WireGuard's authenticated peer identity.

`processEvents(unixTime:)` runs tunnel timers (handshake retries, keepalives, rekeys) through the same underlay routing. `nextDispatchRange` is the earlier of the tunnel's and the activity tracker's deadlines; it scans every configured peer. After a traffic batch, `takeTrafficDispatchRange()` returns the same merge for only the peers that batch touched (and the activity tracker). Peers without traffic keep the deadlines a full scan already reported, so a timer armed from that scan needs only the touched range to see whether traffic moved its deadline earlier. At 1,024 peers the full scan cost about 52 µs per batch (`tunnelDispatch.scan1024`); the traffic query keeps the per-batch cost independent of peer count (`tunnelDispatch.traffic*`). The caller supplies Unix time separately because WireGuard timestamps need wall-clock time, while every deadline uses the injected clock.

## Classifying datagrams

Classification is a dispatch hint. It never validates a length claim, authenticates a sender, checks a STUN transaction or parses STUN attributes; the receiving owner does that. Checks run in this order:

| Condition | Result |
| --- | --- |
| Fewer than 8 bytes | Unknown |
| Top two bits of byte 0 set | Disco if at least 38 bytes and the magic `54 53 f0 9f 92 ac`; otherwise unknown |
| At least 16 bytes and a little-endian `UInt32` type of 1–4 | WireGuard |
| At least 20 bytes, byte 1 is `0x01` and cookie `0x2112a442` at offset 4 | STUN binding |
| Byte 1 `& 0x3f` and byte 7 are zero, protocol `0x7a12` | WireGuard inside Geneve |
| Same, protocol `0x7a11` and a Disco packet after 8 bytes | Disco inside Geneve |
| Anything else | Unknown, handed to WireGuard |

Disco's first byte is `0x54`, while STUN, Geneve and WireGuard types 1–4 all have the top two bits clear, so the branches cannot overlap. Unknown traffic reaches the validating WireGuard receiver, like Go's catch-all. The 38-byte Disco minimum is the six-byte magic plus the 32-byte sender key; the nonce and box are checked later.

``GeneveHeader`` keeps the control bit and 24-bit virtual network identifier. The payload always starts at the fixed eight-byte offset, even when option or critical bits are set. Peer-relay negotiation is not implemented.

## Inspecting decrypted packets

``PacketInspection`` applies the IP-declared length and strict header slicing:

- IPv4 uses the total length and permits one Authentication Header (AH).
- IPv6 uses 40 plus the payload length and follows hop-by-hop (first position only), routing, fragment, destination-options and AH extension headers. Each step consumes at least eight bytes, so work is bounded by the input size.
- UDP must declare length 0 or a length from 8 up to the remaining payload. TCP, ICMPv4 and ICMPv6 headers must parse. Other protocols report port 0.
- Fragments report port 0, because they need not contain a whole transport header. There is no reassembly.

Checksums and TCP options are not validated here. The result is a small owned `PacketInfo`, so the filter never retains packet bytes.

The default initializer uses `DropAllFilter` and denies all inbound plaintext. Callers that will install grants use `BartFilter`, whose empty state is also deny-all and which later updates mutate in place. Capabilities are always empty, as in Rust.

## Admitting replies

Grants describe who may *start* traffic toward this node. A connection this node opens must still receive the other side's answers, which travel toward an ephemeral port that no grant names. Go's filter admits two kinds of packet without consulting grants, and Swift does the same (DP3):

| Packet | Admitted when |
| --- | --- |
| TCP | SYN is clear or ACK is set: anything but a bare connection request |
| ICMPv4 | Echo reply (type 0, code 0) or an error: destination unreachable (3), time exceeded (11) or parameter problem (12), any code |
| ICMPv6 | Echo reply (type 129, code 0) or an error: types 1–4, any code |

Neither rule keeps state. A new TCP connection needs a SYN, and a SYN still needs a grant, so a peer cannot open a connection it is not allowed to open. It can send other segments without one; the stack answers a segment that no connection accepts with a reset, as it does for any unknown connection. The source-ownership check still applies, so a peer can only send packets from addresses it owns, and the inbound router still drops packets for addresses that are not this node's: Go's `local4`/`local6` check, done after the filter instead of before it. This node's addresses include the Tailscale Service addresses that control assigns to it in its `service-host` capability, as Go's `addServiceIPs` adds them to the filter's local networks, so a Service connection's replies are admitted the same way.

UDP has no connection to continue, so Go remembers flows instead (DP4). Each UDP packet `processOutbound` sends records its reply tuple, the packet's addresses and ports reversed, in ``ReplyFlows``, and an inbound UDP packet whose tuple is recorded needs no grant. The table holds Go's 512 most recently used flows: recording a flow or admitting a reply makes it the newest, and a new flow evicts the oldest. Only this node's own packets add flows, so a peer cannot fill the table, and the table is shared by all peers as in Go. Every sender (the netstack, loopback excepted) reaches peers through `processOutbound`, so the single recording point also covers what Go handles separately on its netstack injection path. SCTP, which Go tracks too, is not: the stack has no SCTP sockets.

Only a parsed transport header is classified. Fragments report no TCP flags, ICMP type or UDP ports, so they need a grant as before and record no flow; Go parses a first fragment's header.

The flow table is a dictionary from tuple to slot plus a doubly linked recency list threaded through an array of slots by index, so recording, promoting and evicting are constant time. A continuing transfer repeats the newest flow, which is compared before any hashing. Storage grows with use and stops at the capacity, so a full table allocates nothing more. Recording costs an inspection of every outbound packet. Classifying TCP flags and ICMP types adds about 0.6 ns per inspected packet (4%); recording 128 UDP flows takes 36–40 µs, repeating the newest flow 1.27 µs, both without allocating.

## RFC 8200 IPv6 fragment metadata

An IPv6 fragment header's 16-bit field holds the fragment offset in bits 15–3, two reserved bits 2–1 and the more-fragments flag in bit 0. Swift treats a packet as fragmented when `flags & 0xfff9 != 0`, as RFC 8200 defines, so the reserved bits never imply fragmentation.

This is a deliberate exception to the Rust reference, described under <doc:PacketProcessing#Reference-behavior>. It concerns only the filter metadata: it adds no reassembly, does not adopt Go's filter and authorizes no other parser divergence.

## Recording peer activity

``PeerActivity`` tracks the peers that path discovery and relay management treat as active. A peer is recorded when local traffic is routed to it or when WireGuard emits a response or timer packet for it, once per peer batch. A received plaintext packet alone does not refresh it. Entries expire after 45 seconds without traffic. Collection is scheduled 7.5–12.5 seconds after the first recorded traffic, a ten-second target with a 2.5-second coalescing window, and an entry stays present until a collection actually runs.

## Ownership and layout

``DataPlane`` is a `~Copyable` struct owned by one caller, so tunnel and session state cannot be duplicated by accident. Its `mutating` methods have exclusive access, so no lock or actor is needed inside a processing step. Packet batches are `UniqueArray<Packet>` values grouped by destination. `consuming` hands a batch to the next stage and `borrowing` inspects one without taking it. Swift cannot partially consume a stored property of a non-frozen type from another module, so `exchange(&value, with: UniqueArray())` moves the contents out and leaves a valid empty owner, without freezing the layout.

Borrowed `Span` views stay inside the synchronous classification and inspection helpers. Geneve removal changes the packet's visible range without moving payload bytes. `Packet.resize` reserves capacity before writing zero padding and keeps WireGuard header and tag room.

The filter parameter is `F: Filter & ~Copyable`, so both ordinary filters and the uniquely owned BART filter fit. Rust uses `Arc<dyn Filter>` and a dynamically typed endpoint. The generic form is a design choice that matches the existing router API, not a requirement. Native call sites are pre-specialized with `@specialized(where C == ContinuousClock, Address == DiscoAddress, F == BartFilter)`.

## Reference behavior

The assembly follows tailscale-rs `ts_dataplane` (`lib.rs`, `packet_ident.rs`) at tailscale-rs v0.7.1. Go `tailscale.com` v1.90.0 is the wire authority for classification and filtering. Four deliberate differences from Rust exist:

- **DP1, IPv6 fragment bits.** Swift uses the RFC 8200 layout above, a bounded exception. Pinned etherparse 0.19.0, used by Rust, tests `0xff9f` in `Ipv6FragmentHeaderSlice::is_fragmenting_payload`, and its offset and more-fragments accessors use the same nonstandard layout. Go's IPv6 filter parser leaves extension headers opaque and offers no alternative reading. In the checked-in Rust corpus exactly two vectors differ: fragment low bytes `0x20` and `0x40` are nonzero RFC offsets, which Rust reads as reserved bits and reports UDP port 80, while Swift reports port 0. Other bit patterns can differ too; two is the count in this sampled corpus. The replay still compares those vectors' length, addresses and protocol.
- **DP2, classification.** Swift follows Go `magicsock.packetLooksLike`, and reproduces all of Go's `Test_packetLooksLike` cases with only the random STUN transaction ID fixed. Unlike Rust, Go requires the STUN binding byte as well as the length, top-bit and cookie checks; needs 38 bytes for Disco; and recognizes Geneve by its version, reserved fields and known protocol. Swift removes the recognized eight-byte Geneve prefix before dispatch, as Go does; Rust's assembly passes the original packet on after classifying it.
- **DP3, reply admission.** Rust's `DataPlane::process_inbound` admits a packet only when `packet_filter.can_access` matches a grant, so replies to this node's own TCP connections and pings are dropped unless the policy also grants traffic back toward it. Swift follows Go `wgengine/filter` `runIn4`/`runIn6` at tailscale.com v1.104.5 (`78838476328d1a97dc05400ad23086a9dbe616da`): "tcp non-syn" (`IsTCPSyn` is `flags & (SYN|ACK) == SYN`) and "icmp response ok" (`IsEchoResponse`, `IsError`), only for this node's destinations. The ported cases are in `ReplyAdmissionTests`.
- **DP4, UDP reply flows.** Rust keeps no flow state. Swift follows Go's `filterState`: `runOut` and `UpdateOutboundFlowState` add the reversed tuple of each outbound UDP packet to a `flowtrack.Cache` of `lruMax` (512) entries, and `runIn4`/`runIn6` accept a cached tuple ("cached"). SCTP is not tracked. `ReplyFlowTests` ports `flowtrack_test.go` `TestCache` and `filter_test.go` `TestUDPState`.

Go's other inbound rules are not adopted: ICMP to any address with an open port ("icmp ok"), protocol-only grants, TSMP, and the pre-filter's fragment, multicast and link-local handling.

Loopback that bypasses encryption and the inbound filter, and the empty capability set, match Rust.

## Validation

- `DataplaneReferenceTests` replays the 7,405 Rust inspection results recorded at the historical `b44db0da` pin (`ts_dataplane` unchanged at v0.7.1) at byte offsets 0, 1 and 7 and requires exactly the two DP1 exceptions. Regenerate or check the corpus with `python3 scripts/references/fixtures.py write dataplane` (or `check dataplane`), which builds the historical reference through `scripts/references/build-reference.py dataplane --historical`. Rust never links into Swift.
- `PacketInspectionTests` checks all 65,536 fragment fields against the RFC offset and more-fragments definition, including the reserved bits.
- `GoPacketIdentTests` reproduces Go's classification cases.
- `DataPlaneTests` covers encrypted IPv4 and IPv6 traffic, default deny, port grants, spoofed-source rejection, route and loopback handling, clock-driven retries and classification source metadata.
- `ReplyAdmissionTests` ports Go `filter_test.go` `TestFilter`'s TCP cases through the encrypted dataplane, each as a bare SYN (grant required) and as an ACK (local destination required), and checks every TCP SYN/ACK class, ICMPv4/ICMPv6 type and code, source ownership and fragments. `UnsolicitedSegmentTests` (Netstack) checks that a closed port resets and a listener resets or drops non-SYN segments without opening a connection.
- `python3 scripts/interop/live.py run core-api --scenario one-way` runs Swift and Go tsnet under a Headscale policy that grants only ports 4000 and 8000: Swift's TCP connections to Go work over IPv4 and IPv6 with no grant toward Swift, as do its UDP exchanges, and Go's connections to a Swift listener time out. With DP3 disabled Swift's TCP connections time out, and with DP4 disabled its UDP exchanges do. `DERPAdapterTests` and `DERPAssemblyTests` run a WireGuard handshake and queued IP delivery through the real DERP sender and client.
- `scripts/interop/live.py run wireguard` checks the underlying tunnel against stock kernel WireGuard in a disposable network namespace, in both roles; set `WG_TOOL` when `wg` is not on `PATH`. It does not exercise this assembly's routing, filter or classifier.
- `bash scripts/fuzz-wire.sh --replay` exercises classification and inspection on arbitrary unaligned suffixes under AddressSanitizer.
- `scripts/benchmarks/bench.py run dataplane NEW_SNAPSHOT` measures the classifier, inspection and assembled kernels; `--all COMPARISON_BASELINE` captures the whole suite against unchanged thresholds.
