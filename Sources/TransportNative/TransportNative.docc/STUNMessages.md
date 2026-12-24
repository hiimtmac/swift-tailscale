# STUN binding messages

Learn the node's public UDP address and port from the bytes a STUN server reflects, and decide exactly which replies to believe.

## Overview

A node behind a network address translator (NAT) does not know the address and port that peers see when it sends UDP. STUN (Session Traversal Utilities for NAT, RFC 8489) answers that question: the node sends a *binding request* to a server, and the server replies with the source address it observed, the *mapped address*. Tailscale runs STUN on its DERP relay servers. The node advertises the mapped address to control as a candidate direct endpoint, so the request must leave from the same socket as WireGuard and Disco traffic; another socket would usually receive a different NAT mapping.

This target uses STUN only for that purpose. It sends one request shape and accepts only binding success replies; TURN relaying, authentication and the rest of RFC 8489 are out of scope. ``STUN`` is the pure codec: it never opens or owns a socket. Scheduling, retries and publication live in the `DataplaneNative` runtime.

## The request

``STUN/request(transaction:)`` returns exactly 40 bytes:

| Bytes | Field | Value |
| --- | --- | --- |
| 0–1 | Message type | `0x0001`, binding request |
| 2–3 | Attribute length | `20`, everything after the header |
| 4–7 | Magic cookie | `0x2112a442` |
| 8–19 | Transaction ID | 96 random bits, ``STUNTransactionID`` |
| 20–31 | SOFTWARE attribute | type `0x8022`, length 8, `tailnode` |
| 32–39 | FINGERPRINT attribute | type `0x8028`, length 4, CRC |

The fingerprint is the IEEE CRC-32 of bytes 0–31, XORed with `0x5354554e`. It is computed after the final message length is in the header, as RFC 8489 requires. A fresh transaction ID correlates each request with its reply.

## Accepting a reply

``STUN/decode(_:)`` turns one datagram into a ``STUNResponse``: an owned transaction ID and a numeric address and port. It applies these rules in order:

1. At least 20 bytes, the top two bits of the type clear and the magic cookie present; otherwise ``STUNError/notSTUN``.
2. The message type must be binding success, `0x0101`; requests, indications and error replies are ``STUNError/notSuccessResponse``.
3. The declared length must fit in the datagram. Bytes after it are ignored.
4. Every attribute's header, value and padding to four bytes must fit inside the declared length, including attributes that are skipped.
5. XOR-MAPPED-ADDRESS (`0x0020`, and the legacy `0x8020`) and MAPPED-ADDRESS (`0x0001`) are decoded. A malformed one rejects the whole reply, even after a valid address. The reserved byte and any excess value bytes are ignored.
6. Every other attribute is skipped, including a reply's FINGERPRINT and MESSAGE-INTEGRITY.
7. The last XOR address wins. The last plain MAPPED-ADDRESS is used only when no XOR address is present; with neither, the reply is ``STUNError/missingAddress``.
8. An IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) is reported as IPv4.

None of this authenticates the reply. The magic cookie only tells the dataplane that a datagram is STUN rather than Disco or WireGuard, and neither the fingerprint nor the random transaction ID is a cryptographic check. The runtime accepts a reply only for the outstanding transaction, but not because its source matches the server: NATs can rewrite that too.

## Memory and ownership

Decoding borrows the datagram as a `Span<UInt8>` and reads integers with bounds-checked `RawSpan` loads, so the parser needs no `unsafe` code. The result owns everything it needs, so nothing borrowed outlives the receive buffer or crosses an `await`. The request is an `InlineArray<40, UInt8>` and the transaction an `InlineArray<12, UInt8>`, which are small enough to copy as values. Neither direction allocates.

## Choosing servers

``STUNServers/endpoints(in:resolve:)`` turns a DERP map into the ordered list of servers to try:

- Regions are visited in ascending ID order so retries are reproducible; nodes keep their order within a region.
- A node with STUN disabled, or with IPv4 disabled, is skipped. STUN-only nodes are eligible.
- A fixed IPv4 address is used directly. A hostname is resolved, and DNS may return either address family.

Hostnames are resolved one at a time with the blocking `getaddrinfo` call on a one-thread NIO pool. ``STUNServers/endpoints(in:resolve:)`` starts one pool per map only when the map names a server, shares it across that map's lookups, and tells it to shut down when it returns; starting a pool per hostname cost about three times as much per lookup (about 100 µs against 33 µs for a numeric name in a debug build). ``STUNServers/resolve(_:port:)`` resolves one name on its own pool the same way. Lookups happen only when the DERP map changes, so no pool is kept alive between maps: a process-wide pool was reported as a leak by LeakSanitizer. An OS lookup that has already started cannot be interrupted, so a cancelled caller, such as a stopping node or one with a new DERP map, returns without it, and its worker ends when the system call does. Lookups are injectable so lifecycle tests stay deterministic.

## Reference behavior

Reference difference **S1**. Swift encodes requests like Rust `ts_netcheck::stun` (tailscale-rs v0.7.1; the corpus was recorded at `b44db0da`, and `ts_netcheck::stun` is unchanged) and decodes replies like Go `net/stun.ParseResponse` (Go v1.90.0). The rules in <doc:STUNMessages#Accepting-a-reply> are Go's. This is a bounded exception for the STUN wire format only; it does not bring in TURN, relay or other NAT traversal behavior from either reference.

| Input | Rust | Go and Swift |
| --- | --- | --- |
| Go's sipgate and powervoip test replies | Rejects | Accepts the mapped address |
| IPv4-mapped IPv6 address | Keeps the IPv6 form | Reports IPv4 |
| Request, indication or error type with an XOR address | Accepts the address | Rejects; requires binding success |
| Repeated XOR address | First one | Last one |
| MAPPED-ADDRESS only | Rejects | Accepts as a fallback |
| Legacy `0x8020` XOR attribute | Not an address | Accepted |

Rust builds requests through `stun-rs`'s general message and attribute graph in a 128-byte buffer; Swift writes the single required shape directly.

`Tests/TransportTests/Fixtures/STUNReferenceCases.swift` records both references' results for 520 inputs, including all nine of Go's `TestParseResponse` vectors; 143 differ. Malformed attributes, padding, unknown attributes, fingerprints, integrity attributes and length handling are all covered. Regenerate the corpus from the pinned references with:

```sh
python3 scripts/references/build-reference.py stun
python3 scripts/references/fixtures.py write stun
```

The wire fuzzer's `ParserFuzz.stun` target seeds from the same corpus and checks each accepted reply against an independent attribute walk.

## Topics

### Codec

- ``STUN``
- ``STUNResponse``
- ``STUNTransactionID``
- ``STUNError``

### Servers

- ``STUNServers``
