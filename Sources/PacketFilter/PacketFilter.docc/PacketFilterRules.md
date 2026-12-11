# Rule values

Describe the access grants a packet filter evaluates: who may send, with which protocol, to which addresses and ports.

## Overview

The control server sends each node a packet filter: lists of *rules*, each of which grants some traffic. There are no deny rules; a packet that no rule grants is dropped. This article covers the values that describe rules. How a filter evaluates them is in <doc:PacketFilterEvaluation>.

A ``Rule`` has three constraints, and all three must match:

| Constraint | Type | Matches when |
| --- | --- | --- |
| Source | ``SrcMatch`` | The source address is inside one of `pfxs`, **or** the sending node holds one of `caps` |
| Protocol | `protos: [IpProto]` | The packet's protocol number is in the list |
| Destination | `dst: [DstMatch]` | At least one entry matches; within a ``DstMatch`` the destination address must be inside one of `ips` **and** the port inside `ports` |

An IP prefix such as `10.0.0.0/8` is an address plus the number of leading bits that must match. Capabilities are strings attached to the sending node in its peer metadata; they never come from the packet. A ``Ruleset`` is an array of rules that a filter stores under one name.

``PacketInfo`` is what a filter inspects: source and destination address, protocol number and the relevant destination port. It owns those values and borrows nothing, so it can outlive the packet it describes, and creating one parses no packet.

## Value rules

- **Empty means nothing.** A default ``Rule`` has an empty source, protocol and destination list and grants nothing. In particular its protocol list is empty: the ICMP, ICMPv6, TCP and UDP defaults belong to the JSON decoder in `Control`, not to this type.
- **Protocol numbers are signed 64-bit.** ``IpProto`` keeps the full `Int64` range, including negative values and values above 255, because Tailscale uses numbers outside the one-byte IP protocol field. `Int64` rather than `Int` keeps that range on 32-bit Wasm. The constants are ``IpProto/icmp`` (1), ``IpProto/icmpv6`` (58), ``IpProto/tcp`` (6) and ``IpProto/udp`` (17).
- **Port ranges keep both endpoints.** ``PortRange`` is inclusive and may be reversed, such as `65535...0`, which contains no port. Swift's `ClosedRange` cannot represent a reversed range, so the type stores two `UInt16` values.
- **Prefixes keep host bits.** `IPPrefix` from BART stores the address as given, like Rust's `IpNet`. Nothing here canonicalizes, sorts or deduplicates rules.
- **Capabilities are opaque strings.** They are neither validated nor normalized. Comparisons use UTF-8 bytes (see <doc:PacketFilterEvaluation#Names-and-capabilities>).

## Ownership

The rule types are copyable structs built from `Array` and `String`. A copy shares storage until one side is mutated (copy-on-write), so copying a configuration and then editing it gives an independent configuration, as Rust's explicit `Clone` does, without an eager deep copy. This is a storage choice, not a measured speed claim. A noncopyable container would forbid that convenient copying and would not enforce anything these freely duplicable values need. The compiled evaluator, which does need a single owner, is a separate type.

All types are `package` scoped, `Sendable` and `Equatable`; ``IpProto`` is also `Comparable` and `Hashable`, and ``PortRange`` is `Hashable`. Rust also derives hashing for its address-holding aggregates; Swift omits it because nothing uses those values as hash keys. The target depends on the local `Bits` and `BART` targets and on `BitCollections` from the approved swift-collections package.

## Reference behavior

The values port tailscale-rs v0.7.1 `crates/net/overlay/ts_packetfilter/src/rule.rs`, `ip_proto.rs` and `lib.rs`:

| Rust | Swift |
| --- | --- |
| `Rule`, `SrcMatch`, `DstMatch` | ``Rule``, ``SrcMatch``, ``DstMatch`` |
| `RangeInclusive<u16>` | ``PortRange`` |
| `IpProto(i64)` | ``IpProto`` |
| `PacketInfo` | ``PacketInfo`` |
| `Vec<Rule>` | ``Ruleset`` (`[Rule]`) |

Representable values are the same as Rust's, including reversed ranges, the whole protocol domain and arbitrary capability strings. There is no behavior difference.

## Validation

The Rust value files have no unit tests of their own; their crate's four tests exercise the map filter and are replayed as described in <doc:PacketFilterEvaluation#Validation>. `RuleTests` covers empty defaults, the protocol domain and its ordering, inclusive and reversed ports, independent nested copies, owned packet metadata and transfer through a task group under complete concurrency checking. The Embedded probes in `scripts/embedded/` build IPv4 and IPv6 rules, edit a copied configuration and pass runtime `Int64` protocol values across the module boundary.
