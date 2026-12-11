# Control message models

Decode and encode registration and map messages exactly as Go's control server writes and reads them.

## Overview

The control server tells each node who it is, which peers it can reach, which relays exist and which traffic is allowed. It does so in JSON messages: ``RegisterRequest`` and ``RegisterResponse`` while joining the network, then ``MapRequest`` and a stream of ``MapResponse`` values. A *netmap* is the state those map responses describe. The server is written in Go and its `tailcfg` package defines the messages, so Go's `encoding/json` behavior is the specification, including how it treats `null`, duplicate keys, letter case and integers. Being merely *a* correct JSON decoder is not enough: accepting a message Go rejects, or reading a field differently, changes what the node believes about its network.

The models cover nested nodes, host information, network and DNS configuration, DERP regions, users, peer changes, ping requests, dial plans, locations, TPM and client-version records and Tailnet Lock information. They are package-scoped data; turning them into connections, peer state or packet filters happens elsewhere.

## Decoding and encoding

``ControlJSON`` is the only entry point:

```swift
let response = try ControlJSON.decode(MapResponse.self, from: bytes.span)
let body: [UInt8] = try ControlJSON.encode(request)
```

Decoding borrows the input `Span<UInt8>` only for the call, first rejects malformed punctuation with Go's rules, then parses with the pinned swift-serialization JSON deserializer (<doc:/documentation/JSONSupport/SerializationDependency>). Every failure is the single ``ControlJSONError/invalidJSON``; diagnostics never carry message contents. The result owns all of its storage, so it can outlive the network buffer and cross actors.

### Decode failures

Go's errors name the failing field and type. Swift's public error stays ``ControlJSONError/invalidJSON``, because control errors reach public node state as text and repeated equal failures are deduplicated. To keep failures diagnosable, `ControlJSON.decode` and `MapFrameDecoder.next` pass an optional `onFailure` callback a ``ControlDecodeFailure``. It holds the stage (frame, punctuation, model or fragment), the error kind without its text, the byte offset when the decoder records one (lexical errors such as a bad literal or escape; not punctuation, number or type errors, because recording offsets in the punctuation check slowed map decoding by 3–5%), and the shape of the coding path, with array positions kept and every key replaced by `.`, capped at 16 components. It never holds keys, values or other message text. `ControlNative` logs it as a warning, `Control response decoding failed`, naming the response (`map`, `register`, `key` or `certificateDNS`).

Each model conforms to ``ControlValue``. Records with named fields conform to ``ControlRecord``: an explicit `Field` enum lists Go's field names in lowercase, and decoding starts from `decodingDefault` and applies fields in wire order. Encoding writes Go's spellings, such as `Hostinfo`, `IPNVersion`, `OS` and `sshHostKeys`.

## Go field rules

These rules apply to every record. The general Go JSON rules they build on, such as case folding and integer spelling, are in <doc:/documentation/JSONSupport/GoJSONPolicy>.

| Input | Result |
| --- | --- |
| Key differs only in letter case | Matches the field, using Go's simple Unicode folding |
| Unknown key | Ignored, but its value must still be valid JSON |
| Field repeated | Each occurrence is applied in order. A later record or dictionary value merges into the earlier one; a later scalar or array replaces it. An invalid earlier occurrence still fails the message |
| `null` for a scalar or record field | Keeps the current value |
| `null` for an array or dictionary field | Resets it to its default |
| `null` for an optional field | Sets it to `nil` |
| Dictionary key | Case-sensitive; a repeated entry decodes a fresh value and replaces the old one |
| Integer field | Rejects fractions, exponents, quoted numbers, booleans and out-of-range values, including inside arrays |
| Nesting deeper than 127 arrays and objects | Rejected before decoding, as the Rust reference's serde_json |

Field lookup groups each record's names by first byte, folding `ſ` and the Kelvin sign the way Go does, so a key is compared only with names that can share its first letter. The full Go matcher still decides every match.

## Values that keep their source text

Some fields must survive a decode and re-encode without change:

- ``RawJSON`` holds an opaque JSON value, such as a capability argument, as its exact source text, including whitespace, duplicate keys and numbers too large for any Swift type. While decoding, the model records only the position of each opaque value as a path of ordinals; after the parse, ``ControlJSON`` scans the input once to find each value's byte range and stores the text. Encoding writes `null` at each opaque path and then splices the original text into the output. Paths, not marker strings, identify the values, so user text can never be confused with a placeholder.
- ``ControlTimestamp`` keeps RFC 3339 text rather than a `Date`, so nanoseconds are not rounded through a `Double`. It checks calendar fields itself (rejecting February 30 or hour 24, which Foundation would normalize) and requires the zone suffix to end the string, rejecting trailing junk, whitespace and a lowercase `z`. Canonical UTC text with zero to nine fractional digits is accepted directly; other spellings are confirmed with Foundation's ISO 8601 parser. A bare `null` timestamp decodes as Go's zero time, `0001-01-01T00:00:00Z`.
- ``JSONBytes`` follows Go's `[]byte`: base64 text, or an array of byte integers. Signatures encode as base64.

## Presence and empty collections

Optional collections distinguish a missing or `null` field from an explicit empty one, because map updates treat them differently (<doc:NetmapUpdates>). In particular, ``MapResponse`` keeps `PacketFilters` entries whose value is `null`; that means "delete this named filter". Go re-encodes some empty slices as omitted (`omitempty`), so tests check these cases separately from Go round trips. ``CapabilityMap`` treats a `null` argument list as empty while keeping the capability present.

## Vocabularies and field types

- ``EndpointType``, ping types and the service, environment and link strings stay open: an unknown value is kept as data so a newer server does not make a map update fail. Keeping a value does not implement the feature it names.
- ``MapRequest`` exposes endpoints as ``Endpoint`` values that pair an address with its type, and splits them into Go's parallel `Endpoints` and `EndpointTypes` arrays on the wire. Decoding keeps every address and supplies `.unknown` when fewer types arrive; surplus types are dropped.
- ``FilterRule`` carries both network destinations (`DstPorts`) and application grants (`CapGrant`), since Go's record allows both at once. An application-only grant produces no network permission. An empty or missing `IPProto` means ICMP, ICMPv6, TCP and UDP.
- ``IPRange`` turns an inclusive address range into aligned CIDR blocks by repeatedly taking the largest power-of-two block that both starts on the current address and fits in what remains. The whole IPv6 space and reversed ranges have explicit non-overflowing paths.
- `SignatureType` uses Go's text names (`signature-none`, `signature-v1`, …); `.none` is the default and is omitted.
- ``HardwareAttestationPublicKey`` requires Go's `hwattestpub:` prefix and a valid uncompressed P-256 point, checked with swift-crypto. This validates the field; it does not implement hardware attestation.
- ``CapabilityVersion/current`` is V152, Go v1.106's version; <doc:CapabilityVersions> records what each version since 130 requires. Other constants are vocabulary and do not raise it.
- ``PingResponse`` is the pinned Rust unit placeholder and encodes as `null`; the ping-results protocol is not implemented.

## Ownership

Rust's serde models borrow strings and capability fragments from the input and therefore carry a lifetime tied to it. Swift models are ordinary copyable structs with `String`, `Array` and `Dictionary` storage. Copy-on-write lets a consumer keep a decoded update without keeping the receive buffer, and without an actor just to hold data; these values contain no secrets and need no unique ownership. Opaque fragments are filled in through a small `Mutex`-protected box shared only between the model and its pending request inside one ``ControlJSON`` call; ordinary records need no lock.

## Reference behavior

The models port `ts_control_serde`, `ts_packetfilter_serde`, `ts_capabilityversion`, `ts_nodecapability` and `ts_peercapability` from tailscale-rs v0.7.1 (unchanged since the original `b44db0da` port except `ts_capabilityversion` becoming `no_std`), keeping their BSD-3-Clause headers. The wire rules come from Go `tailcfg`: the original oracle is tailscale v1.90.0 (`Validation/Interop/GoDERP/historical.mod`), and the current oracle is the Go pin in `Validation/Interop/GoDERP/go.mod`, whose version the generated fixture header names. The v1.104.1 refresh recorded that newer Go omits some default-valued fields while acceptance and decoded values stay unchanged across all 56 oracle cases; later regenerations kept identical string literals. Where Rust and Go differ, Swift follows Go. These differences come from source comparison and generated fixtures, not live-server runs.

| ID | Rust | Go and Swift |
| --- | --- | --- |
| CM1 | Generic PascalCase spells `HostInfo`, `IpnVersion`, `Os` | `Hostinfo`, `IPNVersion`, `OS`, `sshHostKeys`; case-folded decoding also accepts Rust's spellings |
| CM2 | Node addresses are one IPv4 and one IPv6 | A list of prefixes of any length |
| CM3 | A filter rule has network *or* application grants | Both may be present |
| CM4 | TPM manufacturer is four characters; model and firmware are strings | Manufacturer string, signed integer model, UInt64 firmware |
| CM5 | Ping types are a closed enum | Comma-separated string; unknown names kept |
| CM6 | `SignatureType` encodes as integers | Text names |
| CM7 | Byte fields encode as JSON arrays | Base64 signatures; typed `hwattestpub:` keys |
| CM10 | chrono accepts some trailing whitespace and lowercase `z` | Rejected, per 17 actual `Node.Created` probes; no broader grammar claim |
| CM11 | Endpoints and types are zipped, truncating to the shorter list | Every address kept; missing types are `.unknown` |
| CM12 | A malformed or mistyped A/AAAA extra record, a STUN port outside 1...65535 (other than 0 and −1), or an unparseable filter source or destination address fails the whole document | Go keeps the strings and skips the value later. Swift decodes such a record as `.other`, the port as STUN disabled (Go `nodeAddrPort`), and the address as `IPRange.invalid`, which matches nothing and keeps its text |

Each row has fixture evidence: host and request fixtures assert the CM1 spellings; a one-address Go node fixture decodes (CM2); a mixed Go filter fixture and the original Rust network and application fixtures pass (CM3); a synthetic TPM fixture covers a signed model and `UInt64.max` firmware (CM4); a decode and re-encode regression keeps unknown ping types (CM5); `ControlTimestampReferenceFixtures.swift` records both references' results (Go v1.104.1, tailscale-rs `0d41a6ff725c`; chrono 0.4.45 is unchanged at v0.7.1) for the 17 CM10 probes; and `ControlCompositeFieldRegressionTests` covers CM11; `GoLenientDecodingTests` covers CM12. Before CM12 one such value in a full netmap made every map poll fail, so the node reconnected indefinitely without coming up; whether a production control server sends such values is not verified. These rows are source and fixture comparisons, not live-registration results, and no question about them has been sent to upstream maintainers.

The address and prefix differences CM8 and CM9 are described in <doc:ControlAddresses#Reference-behavior>.

## Validation

`Tests/ControlTests` keeps the upstream test names and exact inputs (`ControlReferenceTests`, `FilterReferenceTests`, `UpstreamIPRangeTests`), including the NextDNS URL with its escaped `\u0026`. The filter property test is a deterministic 4,096-case sample, with exhaustive small IPv4 ranges checking coverage and alignment. `ControlGoFixtures.swift` and `CurrentControlGoFixtures.swift` are generated by `Validation/Interop/GoDERP/control/main.go` from the historical and current Go pins; `UpstreamControlTests` compares their decoded values field by field. They compare selected fields after Go normalization, not every possible payload.

```sh
# Check both Go fixtures reproduce (the pinned Go comes from scripts/go_toolchain.py,
# or SWIFT_TAILSCALE_GO); the pinned Rust tests run in `make reference-check`.
python3 scripts/references/fixtures.py check control-go control-go-current
# Complete map decode against Rust on identical fixture bytes.
scripts/benchmarks/bench.py run control NEW_UNUSED_SNAPSHOT
```

Swift 6.4 hit an LLVM verifier failure on test expressions that borrowed spans from temporary encoded buffers. The tests bind each buffer to a local before borrowing it; assertions, safety settings and sanitizer runs are unchanged.

The `ParserFuzz.control` fuzz target round-trips opaque values, map responses and filter rules and decomposes their ranges.
