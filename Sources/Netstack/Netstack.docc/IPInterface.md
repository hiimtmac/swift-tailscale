# The IP interface

Parse, validate and answer IP packets the way the selected smoltcp configuration does, including fragments, ICMP errors and raw sockets.

## Overview

``StackInterface`` is the synchronous protocol state of the stack: interface addresses, raw, UDP and TCP sockets, the IPv4 reassembly table and the shared fragment identifier. It is `~Copyable`, so it can be moved but never silently duplicated, and ``UserspaceStack`` owns exactly one. `process(_:now:)` consumes one complete packet and returns the packets it produces; packet bytes are borrowed as a `Span<UInt8>` only during that call. Header access and emission use the `Wire` module's safe views and builders; there is no unsafe pointer conversion.

The reference is tailscale-rs v0.7.1 with its locked smoltcp 0.14.0. Its wrapper selects IP medium, IPv4, IPv6, both fragmentation features, raw, ICMP, UDP and TCP sockets (no congestion-control feature since v0.7.1), and disables smoltcp's default features. In particular `auto-icmp-echo-reply`, multicast group protocols, Ethernet and 802.15.4 are not selected, so the bare interface never answers an echo request. Ping handling belongs to the dataplane.

The behavior below is that *effective* configuration, which is not always what a feature name suggests.

## Receive checks

Malformed or unsupported device input is discarded; `process(_:now:)` never throws.

- The IPv4 header checksum is verified. The device pipe advertises ignored checksums, but the interface was created with the default capabilities (verify on receive, compute on transmit), so Swift never disables validation on the pipe's say-so.
- An IPv4 source must be unicast or unspecified; an IPv6 source must be unicast.
- IPv4 delivers to an interface address, broadcast or `224.0.0.1`. IPv6 delivers to an interface address, `::1`, `ff02::1` or a solicited-node address. smoltcp 0.14.0 matches solicited-node addresses by comparing only the last two bytes, without checking the multicast prefix; Swift keeps that comparison for differential parity, not as an RFC-correctness claim.
- UDP: the destination port must be nonzero and the length must fit. IPv4 accepts a zero (omitted) checksum; IPv6 requires valid checksum arithmetic (see <doc:UDPSockets#Reference-behavior>). Bytes after the UDP length are ignored.

## ICMP errors

| Input | IPv4 reply | IPv6 reply |
| --- | --- | --- |
| Unknown protocol, no raw socket | Protocol unreachable (3/2) | Parameter problem (4/1, pointer 40) |
| Valid UDP to an unbound port, no raw socket | Port unreachable (3/3) | Port unreachable (1/4) |

No error is generated for an IPv4 broadcast or multicast source or destination. Quotations are truncated so the reply fits the minimum MTU: 576 bytes for IPv4, 1,280 for IPv6. IPv6 replies from a non-unicast destination choose a source with smoltcp's scope and common-prefix rules.

IPv6 hop-by-hop options are parsed before any action. Four options are kept; a fifth is parsed and then parsing stops, as the reference's fixed-capacity push fails there. Option actions follow the high two bits: skip, discard, or parameter problem with pointer 40 (suppressed for multicast destinations when the action says so).

## Fragments

IPv4 is the only family with fragment handling in this configuration:

- **Reassembly (N9).** Up to eight datagrams may be in progress, each keyed by source, destination, protocol and identification. One source holds at most four, and a fifth replaces that source's oldest. A new datagram that finds the table full replaces the oldest overall. A fragment that would extend a datagram past 65,515 payload bytes is dropped without claiming a slot. `FragmentAssembler` grows its byte storage on demand (the selected `alloc` build) and tracks at most four disjoint received ranges. Bytes are written before checking whether another range fits, and a later overlapping fragment overwrites earlier bytes, both as in the reference. The final fragment fixes the total size; a different second declaration is rejected. The completed payload is lent to a closure through `withAssembled`, whose generic result may be `~Copyable` so it can return owned packets; no borrowed view escapes.
- **Expiry.** A datagram expires strictly more than 30 seconds after its first fragment; later fragments do not refresh it. The runner's timer fires at the earliest deadline plus one microsecond, the reference's timestamp resolution. The reference expires entries only while polling; Swift releases idle datagrams at their deadlines, which changes no packet outcome. Completion keeps a slot's byte storage for reuse; replacement and expiry release it.
- **Transmit.** Packets larger than the MTU are split into fragments whose non-final payloads are multiples of eight bytes, up to a fixed 1,500-byte staging ceiling; larger packets are dropped. The identifier starts at 3 (`Rand::new(0).rand_u16()`) and advances on every IP dispatch, including IPv6 and unfragmented packets, so UDP, raw and TCP output stay in step.

The IPv6 fragmentation feature does not give smoltcp 0.14.0 an IPv6 fragment path: a Fragment next header is treated as unknown (or delivered to a raw socket for protocol 44), and oversized IPv6 output is dropped. Swift preserves that limitation rather than adding an implementation.

## Raw sockets

Raw sockets observe IP traffic by family and protocol number, including traffic that a UDP or TCP socket also receives. They are synchronous ``StackInterface`` facilities (`openRaw`, `receiveRaw`, `closeRaw`, `transmitRaw`), not an asynchronous socket API.

- IPv4 delivery happens *before* destination filtering; IPv6 delivery happens after it and strips the first hop-by-hop header while keeping the original header metadata. The queued header is normalized: options, traffic class, identification and fragment flags are discarded.
- Each socket has a 4,096-byte ring and 32 message slots. Wrapping the ring consumes a padding entry and a slot. A full ring drops the packet, but the packet still counts as raw-handled, which suppresses the unbound-protocol or unbound-port ICMP error.
- A truncated read consumes the whole queued packet.
- Sending validates the protocol, recomputes the IPv4 checksum and dispatches through the normal MTU and fragment path. As in the reference, the socket's receive family is not enforced on send.
- Closing releases the ring immediately; the next open reuses the vacant index, like smoltcp's `SocketSet`.

## Toolchain constraints

`RawPacketEntry` is a module-level type rather than a private type nested in the ring. Swift 6.4.1 crashed emitting metadata for a private nested element of `UniqueArray` (`Global is external, but doesn't have external or weak linkage!`, LLVM broken module). The workaround keeps ownership, safety and language settings unchanged. Nest the type again once a toolchain builds `swift build --jobs 1` with the private nested form. An assembler that returned a borrowed view of its payload also failed lifetime checking; the closure-scoped `withAssembled` expresses the actual use without an unsafe lifetime override.

smoltcp's no-std CUBIC code calls `f64.powi` and `mul_add`, which need `std`. tailscale-rs v0.7.1 removed the wrapper's CUBIC feature for this reason (see <doc:TCPCongestionControl#Reference-behavior>). Reference tools that need Swift's controller pass `--native-std`, which enables `smoltcp/std` and `smoltcp/socket-tcp-cubic`; no upstream source is patched and no Rust is linked into Swift.

## Reference behavior

The fixtures in `Tests/NetstackTests/Fixtures/InterfacePackets.swift` record outputs of the *selected* wrapper features, not smoltcp's default test configuration. Original echo-request inputs therefore expect no reply here. Ported tests keep their original names and inputs where they apply:

| Reference source | Disposition |
| --- | --- |
| `netcore::Pipe`, `Config`, `direct_set_ips` | Ported, plus runner lifecycle tests the wrapper lacks |
| `iface/fragmentation.rs` | Original inputs; `PacketAssemblerSet` tests ported with N9 replacement instead of failure; expiry, conflict and range-overflow regressions |
| `storage/packet_buffer.rs` | Applicable ring tests; Rust's borrow and peek APIs are not recreated |
| `interface/tests/ipv4.rs`, `ipv6.rs`, `wire/ipv6.rs::test_scope` | Applicable inputs, plus differential size, checksum, filter, fragment and solicited-node cases |
| Ethernet, ARP, 802.15.4, neighbor cache, IGMP/MLD, SLAAC, any-IP, subnet broadcast | Not exposed by this IP-medium, host-prefix configuration; not implemented |
| Standalone ICMP sockets, unfiltered raw sockets, raw peek | Not exposed by the wrapper; not implemented |

### N9 IPv4 reassembly slots

smoltcp 0.14.0 builds with one reassembly buffer (`build.rs` `REASSEMBLY_BUFFER_COUNT`) and a 60-second `reassembly_timeout` (`iface/interface/mod.rs`). `PacketAssemblerSet::get` (`iface/fragmentation.rs`) refuses every other datagram while that slot is held, so a single lost fragment blocked all fragmented IPv4 delivery for a minute, and any peer the filter admits could keep the slot by sending one fragment a minute. The `alloc` buffer also grew to about 128 KiB.

Go's gVisor stack (`pkg/tcpip/network/internal/fragmentation`) keys reassemblers the same way, expires them 30 seconds after creation (`ipv4.ReassembleTimeout`), evicts the oldest above 4 MiB and rejects fragments past 65,536 bytes. Linux uses a 30-second `ipfrag_time` and a 65,535-byte datagram.

Swift keeps smoltcp's per-datagram assembly (four ranges, later bytes win, the first final size is kept) and adopts a fixed eight-slot `IPv4Reassembly` table: four slots per source, oldest replacement, 30 seconds and 65,515 payload bytes, the Linux limit that `StackIPHeader.encode` already clamps to. Overlay sources are authenticated peer addresses, which makes the per-source share meaningful. Worst-case byte storage is about 512 KiB, released as datagrams expire or are replaced. A fast fragment flood from several sources can still displace a legitimate partial datagram, as in gVisor and Linux; datagrams whose fragments arrive together still complete.

The first slot is inline in ``StackInterface``; the other seven are allocated together, once, when a second datagram overlaps the first. An interface whose datagrams arrive one at a time therefore allocates only its byte storage, as before. A fully inline table was measured first and rejected: Swift 6.4.1 copies the whole interface value into a temporary for several non-mutating calls on the per-segment TCP and runner paths, so 1.3 KiB of inline slots slowed `netstack.tcp4Echo64` by about 5% and added runner allocations. Keys pack the IPv4 addresses into integers, consecutive fragments of one datagram reuse the previous slot without a scan, and a cached lower bound on the earliest deadline lets the per-packet expiry check return early. The `regression/one-fragment-assembler` fixture's output is unchanged because its competing datagram never completes; it no longer exercises pool exhaustion. `IPv4ReassemblyTests` covers the table and `UserspaceStackTests` the per-slot runner deadlines.

`Tests/NetstackTests/HostilePacketTests.swift` replays every saved ingress prefix and deterministic byte mutation, repairing IPv4 checksums so mutations reach the transport consumers too, and the same replay runs under ASan. No finite corpus proves full IP conformance.

Ported wrapper code keeps the tailscale-rs BSD-3-Clause attribution, and ported dependency behavior and tests keep smoltcp's 0BSD notice, both recorded in `THIRD-PARTY-NOTICES.md`.

## Validation

```sh
python3 scripts/references/build-netstack-reference.py --native-std
python3 scripts/references/fixtures.py write netstack
python3 scripts/interop/interop-netstack-device.py --binary PROFILE_EXECUTABLE --output OUTPUT_DIRECTORY
python3 scripts/benchmarks/bench.py run netstack NEW_CANDIDATE
```

The device check runs on Linux with `/dev/net/tun`, `ip` and passwordless sudo. It creates a TUN device inside a separate network namespace owned by the Python harness, bridges complete packets to the Swift executable over a NIO UDP socket, and verifies that the kernel accepts the emitted ICMP errors (connected UDP sockets see `ECONNREFUSED`). It changes no host route, and its 30-second Swift timeout uses an injected clock. This is Linux device evidence, not Apple or Android acceptance and not the Go UDP echo check in <doc:UDPSockets>.

## Topics

### Interface

- ``StackInterface``
