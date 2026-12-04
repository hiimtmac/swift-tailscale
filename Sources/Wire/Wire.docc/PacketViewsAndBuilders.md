# Packet views, builders and reference fixtures

Read packet headers in place through lifetime-checked views and write packets into caller-owned storage, checked against etherparse-derived fixtures.

## Overview

Every packet that enters or leaves the tunnel is a byte buffer that some layer must interpret: an IP header, then a TCP, UDP or ICMP header, then payload. This target reads those headers without copying the packet and builds new packets without allocating. The conceptual introduction to IP, TCP and UDP is the *IP packets, TCP and UDP* article in the `Tailscale` catalog; this article covers how the `Wire` target is put together and how it is checked.

## Views borrow, values own

Header views such as ``IPv4HeaderView`` and ``TCPHeaderView`` are `~Escapable` structures holding a `Span<UInt8>`. They parse the bytes rather than casting a Swift struct over network memory, and the compiler keeps each view within the lifetime of the buffer it borrows. Construction checks only what is needed to read fields safely, such as the version, header length and available bytes. A view can therefore read a header from a truncated packet or from the quotation inside an ICMP error.

Fixed-size values, such as addresses and the owned ``IPv4Header`` and ``TCPHeader`` snapshots used for building, are inline value types. ``TCPOptionsIterator`` walks the options of a borrowed TCP header with its own cursor and typed errors instead of conforming to `IteratorProtocol`, whose `next()` cannot throw.

## Checksums are explicit

Constructing or viewing a header never validates its checksum silently. Checksums are separate, explicit operations, such as the UDP and TCP views' `calculateChecksumIPv4` and `calculateChecksumIPv6`, which include the matching pseudo-header; callers decide when to compute or compare them. They share ``Sum16BitWords``, the Internet checksum accumulator with end-around carry, and ``ChecksumLayer``, which checks each layer's payload-length limit before any addition can overflow. The accumulator is a simple safe loop; the measured alternatives did not justify anything more complex.

## Building packets

``PacketBuilder`` combines a ``PacketIPHeader`` and a ``PacketTransportHeader``. It validates sizes and fields first, then appends one complete packet, deriving length fields and checksums, into caller-owned `OutputSpan` storage. Every thrown error leaves the existing output unchanged. Ethernet, VLAN, ARP, automatic IPv6 extension headers and IPv6 jumbograms are outside its scope. The packet filter's IPv6 fragment-metadata rules belong to the dataplane.

## Reference behavior

The general views and builders follow etherparse 0.19.0 as used by tailscale-rs v0.7.1. TCP option iteration follows the etherparse 0.19.0 source locked by v0.7.1 (reviewed at `0d41a6ff725c00c1b16c2f883e61f464243effc9`). Reference generators run as separate development tools; Swift neither builds nor links Rust. Cross-language differences that affect wire behavior, such as Go's userspace UDP checksum rule (N1), are owned by the consumers that apply them.

## Validation

Tests and generated fixtures live in `Tests/WireTests/`; generators and their reference inputs live in `scripts/references/` and `Benchmarks/RustReference/`.

| Area | Check |
| --- | --- |
| IPv4 and IPv6 headers | `python3 scripts/references/fixtures.py check wire-ipv4 wire-ipv6` |
| UDP and TCP headers, TCP options | `python3 scripts/references/fixtures.py check wire-transport wire-tcp-option`; `TransportReferenceCases.swift`, `TCPOptionReferenceCases.swift` |
| Checksums | `python3 scripts/references/fixtures.py check wire-checksum`; `ChecksumReferenceCases.swift`, `TCPChecksumCases.swift` |
| Packet construction | `python3 scripts/references/fixtures.py check wire-packet-builder`; `PacketBuilderReferenceCases.swift` |
| Borrow and lifetime boundaries | `scripts/checks/check-ownership.py wire`, at debug and optimized settings |
| Hostile parsing | `scripts/fuzz-wire.sh --replay`, with the saved corpus |

Generated cases are static text decoded when the tests run, not large nested Swift literals, which keeps test compilation cheap; keep new fixtures in that form.

`WireTests.ParserFuzzTests` also drives the JSON parsers through the shared fuzz dispatcher. Its `boundaries()` sweep is disabled on macOS by a temporary skip for a JSON dependency defect, described in the `JSONSupport` target's New Codable dependency article (`NewCodableDependency.md`).

Component benchmarks run with `scripts/benchmarks/bench.py run checksum`, `scripts/benchmarks/bench.py run tcp-options` and `scripts/benchmarks/bench.py run packet-builders`, each taking a new capture name.
