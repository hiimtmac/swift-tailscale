# Addresses, prefixes and interface zones

Parse control-plane IP addresses, prefixes and socket addresses with Go's spelling rules, and keep IPv6 interface zones exactly as the server sent them.

## Overview

Control messages carry addresses as text: node addresses and routes are *prefixes* such as `100.64.0.1/32`, endpoints are *socket addresses* such as `[2001:db8::1]:41641`, and DNS servers and ping targets are bare addresses. A link-local IPv6 address is only meaningful together with the network interface it belongs to, so it can carry a *zone*: `fe80::1%eth0` or `fe80::1%3`. Small spelling details decide whether a message decodes at all, so the parsers follow Go's `net/netip` exactly rather than a general-purpose parser.

``IPAddressText``, ``IPPrefixText`` and ``SocketAddressText`` parse borrowed UTF-8 with bounds-checked `Span` reads and checked decimal accumulation; the results own their values and outlive the input. Ordinary and escaped JSON strings follow the same rules.

## Spelling rules

| Text | Result |
| --- | --- |
| `192.0.2.129/0`, `/24`, `/32` | Accepted; host bits are kept as written |
| `192.0.2.129/01`, `2001:db8::1234/064` | Rejected: a multi-digit prefix length cannot start with `0` |
| `192.0.2.129/33`, `::/129` | Rejected: length beyond the family's 32 or 128 bits |
| `[::1]:080`, `[::1]:00065535` | Accepted: ports may have leading zeros |
| `fe80::1%eth0/64` | Rejected: prefixes never have zones |
| `[fe80::1%eth0]:80`, `[fe80::1%1]:80` | Accepted; the zone is kept |

The leading-zero rule belongs to ``IPPrefixText`` rather than the shared decimal reader because ports follow a different grammar. Filter rules truncate a prefix to its network address (``IPRange``); model fields do not.

## Zones

Go accepts any non-empty zone in address and socket fields, re-encodes it unchanged, and rejects it in prefixes. The affected fields include node endpoints and masquerade addresses, map-request endpoints, peer-change endpoints, DNS nameservers and bootstrap addresses, and ping-request IPs.

- ``IPAddressText`` stores the zone text byte for byte. Equality and ordering compare zone bytes, so two Unicode spellings that `String` would consider canonically equal remain different zones, as in Go.
- The address is a `UInt128` plus a small family enum whose zoned case is `indirect`. Ordinary addresses therefore stay inline and compact; only the rare zoned value owns a heap box. Storing the zone `String` inline would grow every address, prefix and socket address, and was measured and rejected.
- A numeric zone is an interface index and keeps the full `UInt32` range. A named zone is resolved only when a native socket is needed (`ControlNative`'s `IPAddressText.socketAddress(port:)` and `scopeID()`), through NIO's existing OS lookup. An unknown name, or one containing NUL, fails instead of silently becoming scope 0. A mapped IPv6 endpoint with a nonzero scope keeps its native IPv6 socket family.
- Discovery keeps the zone of a local endpoint through probing, receive and send, so replies on two interfaces stay distinct paths. Disco's 18-byte wire endpoint has no zone, so endpoints decoded from the wire have none.

## Zones in packet filters

Packet filters are a separate boundary. A zoned bare address or range in a filter rule keeps its text for re-encoding, but the network set it produces is zone-free: ``IPRange`` builds its prefixes from the numeric address only, and its `contains(_:)` never matches a zoned address. A zoned prefix spelling is rejected, and invalid zone input never reaches a prefix constructor's precondition. This follows Go's `MatchesFromFilterRules` conversions; JSON acceptance alone does not establish runtime filter behavior.

## Reference behavior

Swift follows Go `tailscale.com` v1.104.1 (`netip`), recorded against tailscale-rs `0d41a6ff725c` with ipnet 2.12.2, both unchanged at v0.7.1. Go results include re-encoding; Rust results are decode-only because several Rust models do not implement `Serialize`. These are model-codec results, not live-server runs.

| ID | Input | Rust | Go and Swift |
| --- | --- | --- | --- |
| CM8 | Zero-padded prefix length such as `/01` or `/064` | Accepted (ipnet allows two IPv4 or three IPv6 digits) | Rejected; padded ports remain valid |
| CM9 | Named zone in an address or socket field | Rejected (numeric socket scopes accepted) | Accepted and kept exactly |

Of the 337 field cases, 258 are prefix cases with 51 Go/Rust differences and 18 scoped-prefix controls. The Node cases include both address families to satisfy Rust's two-address tuple, and Rust's `HostInfo` receives its own `RoutableIps` spelling. Prefix fields covered are Node `Addresses`, `AllowedIPs` and `PrimaryRoutes`, HostInfo `RoutableIPs` and FilterRule `CapGrant[].Dsts`. A separate scope oracle keeps seven filter model cases and seven actual Go `MatchesFromFilterRules` conversions; its 80 scope model cases derive from the original corpus. Where the references disagree, both outcomes stay recorded and Go selects the wire behavior.

## Validation

`Tests/ControlTests/Fixtures/ControlPrefixReferenceFixtures.swift` and `ControlScopeReferenceFixtures.swift` record each input with both references' results; the tests assert Go's. `ControlAddressParsingTests` covers every valid length, IPv4, IPv6 and mapped IPv6, padding, escaped digits, long hostile inputs and the port grammar. `ControlSocketAddressTests` covers native socket round trips including scopes, and the dataplane's two-interface discovery tests cover zone-specific path selection. The 337-case oracle run that produced the fixtures (probe sources, commands and hashes) is kept as local evidence rather than a tracked generator; the committed fixtures are its output.

Before the prefix fix, the regression reproduced 24 model acceptances that Go rejects. Agreement with an older Swift parser did not establish Go parity. Ordinary live topology checks do not substitute for the scoped socket and two-interface regressions. The saved map harness can print a nonfatal `RTNETLINK answers: Invalid argument` while its assertions pass.
