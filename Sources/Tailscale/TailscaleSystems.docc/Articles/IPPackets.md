# IP packets, TCP and UDP

Learn what a packet contains, how transport protocols fit inside IP, and why a parser must check each boundary.

## Overview

An IP packet is a bounded message that carries an IP header followed by a payload. The header identifies a source address, a destination address and the next protocol. That next protocol might be TCP, UDP or ICMP. IP does not promise that packets arrive, arrive once, or arrive in order; higher layers provide the behavior an application needs.

### Address, protocol and port answer different questions

The destination IP address identifies a host or network endpoint. The IP protocol field says how to interpret the payload. For TCP and UDP, a transport header then supplies source and destination ports so the operating system or userspace stack can deliver data to a socket.

TCP presents a reliable, ordered byte stream. It retransmits lost data and handles congestion, but it does not preserve the boundaries of application writes. UDP presents separate datagrams; it preserves each message boundary, but the application must handle loss, duplication and ordering if those properties matter. ICMP carries network diagnostics and control messages such as destination-unreachable reports. A port is not part of an IP address and does not identify a machine by itself.

An inner tailnet packet retains its original source and destination addresses while the tunnel adds an outer transport envelope between the nodes. WireGuard protects the inner IP packet. Direct paths carry its encrypted form over UDP; DERP forwards the encrypted packet through a relay connection. The receiving node removes the tunnel layer before its IP stack handles the original packet.

### IPv4 and IPv6 share a job, not a header layout

IPv4 addresses are 32 bits and IPv6 addresses are 128 bits. Their headers have different sizes and fields. IPv4 can include variable-length options and has a header checksum. IPv6 has a fixed base header plus optional extension headers, and it has no IPv6-header checksum. Both identify their next protocol, but transport metadata may require following headers before a port can be read.

The TCP and UDP checksums cover transport data and selected IP address and protocol fields. They detect many accidental errors; they are not cryptographic authentication. A valid checksum does not prove who sent the packet. The encrypted tunnel's authentication tag provides that separate cryptographic check.

### Read bytes as a bounded format

Network headers are byte sequences, not in-memory Swift structs. A parser should check that a required range is present before reading it, interpret multi-byte integers in network byte order, and distinguish “the fields needed for this decision are present” from “the entire packet is valid for every purpose.” For example, a route lookup may only need the version and destination address; transport delivery may need substantially more validation.

The Swift implementation has separate borrowed views for IPv4, IPv6, TCP, UDP, ICMP and TCP options in `Sources/Wire/`. Builders and checksum routines are separate from read-only views. That separation helps a caller avoid recomputing a checksum just to inspect a destination or accidentally treating a partial header as a complete packet.

The Rust reference uses borrowed parsing helpers such as `zerocopy` and `etherparse`. Swift uses standard-library `Span` and `RawSpan` views. A `Span` can represent elements such as bytes; a `RawSpan` can safely load a fixed-width integer from an offset without assuming alignment. These views borrow their packet owner and cannot be retained after the owner's lifetime or overlapped with mutation. Small results such as an IP address are copied into an owned inline value because that makes the routing API simpler.

These are advanced tools for a boundary that actually needs them. A small owned port number is easier to use than a borrowed view. A packet parser should not add a custom lifetime annotation merely because a view could be borrowed; use a scoped view when it avoids copying a large payload or clearly expresses the parser's contract.

For construction, `PacketBuilder` validates lengths and field ranges before writing into caller-owned `OutputSpan` storage. `OutputSpan` tracks which bytes have been initialized, so the builder can report a typed error without exposing uninitialized output. The packet builder uses ordinary copyable value types and `InlineArray` for fixed headers and options: these settings are reusable configurations, so single-owner types would make copying harder without protecting a protocol invariant. Rust's builder uses consuming type-state steps and writes to `io::Write`; both produce the same supported wire bytes, with different error and storage contracts.

### How this fits the tailnet

The userspace network stack turns application socket operations into TCP or UDP segments and IP packets. The dataplane routes outbound IP packets by their destination, encrypts peer traffic and sends it through an underlay. On receive, WireGuard authenticates and decrypts the packet, the access filter evaluates its source/protocol/destination grant, and the userspace stack processes its transport state.

Continue to <doc:ControlPlane> for the configuration that supplies peer addresses and keys. Later, <doc:PacketJourney> follows a single connection through parsing, route selection, encryption and socket delivery. The maintainer record `Sources/Wire/Wire.docc/PacketViewsAndBuilders.md` collects fixture ownership, reproduction commands, accepted boundaries and retained performance findings.

Previous: <doc:NetworkArchitecture>. Next: <doc:ControlPlane>.
