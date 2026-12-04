# Tailcat addresses

The `tc` address format, its keys and how Swift decodes it exactly as Go does.

## Overview

An address is `tc` followed by the unpadded base64url encoding of a CBOR map, the wire form of Go's `ConnInfo`:

| CBOR key | Field | Encoding |
| --- | --- | --- |
| `p` | Server node public key | 32-byte byte string, always present |
| `k` | Server disco public key | 32-byte byte string, omitted when absent |
| `q` | WireGuard pre-shared key | 32-byte byte string, omitted when absent |
| `r` | Embedded DERP regions | array of region maps, omitted when empty |
| `i` | DERP map region ID | integer, omitted when 0; -1 means "pick by latency" |

Region maps use `i`, `c`, `m` and `N` (ID, code, name, nodes); node maps use `n`, `i`, `h`, `t`, `4`, `6`, `s`, `d` and `x` (name, region ID, host name, certificate name, IPv4, IPv6, STUN port, DERP port, insecure-for-tests). Each short name is the wire format and is never reused. Encoding drops STUN-only nodes and the fields decoding restores: region IDs (index + 1), codes (the ID), node names (the host name) and node region IDs.

### Keys

The disco key is derived from the node private key with HMAC-SHA256 under the label `github.com/tailscale/tailcat disco key v1`, clamped as an X25519 scalar, so the disco key that appears in cleartext on direct paths cannot be linked to the node key that grants access. Addresses without a disco key predate this split and are rejected (``TailcatError/legacyAddress``). Each node's in-tunnel address is Tailscale's ULA prefix `fd7a:115c:a1e0::/48` followed by the first 80 bits of its node key.

### Decoding untrusted input

Addresses arrive from pasted text and DNS records, so decoding is total: every malformed input is an error, never a crash. Swift reproduces the pinned Go decoder (`fxamacker/cbor` v2.9.3 with default options) rather than a strict RFC 8949 profile, so the same addresses are accepted by both:

- Base64 skips CR and LF, rejects padding and ignores unused trailing bits.
- At most 32 nested arrays/maps (tags do not count), 131072 elements, no trailing bytes; indefinite-length strings must use definite chunks.
- Text keys match exactly, then ignoring ASCII case; the first key matching a field wins. Integer keys and unknown names are skipped; other key types fail.
- Null and undefined leave a field zero. Tags 0 and 1 are accepted only on text and integer fields with matching content, bignum tags 2 and 3 only on integer fields, and other tags are ignored. Simple values decode into integers.
- Text must be valid UTF-8 where it is decoded, but unknown values are skipped unchecked. A null region or node is rejected.

## Reference behavior

The codec follows Go Tailcat v0.8.0 (`b9491c13c63925af4119aca70bd21b1691ff3d5b`) (`tailcat.go`, `wire.go`, `disco.go`) with no intended difference. That includes the experimental hybrid handshake's fields (Go `aaf4a7d`). A `"y"` boolean, encoded after `"q"`, marks a server using the hybrid post-quantum handshake (``ServerConfiguration/usesHybridHandshake``). Its `"q"` then carries only the first 128 bits of the pre-shared key. A key of the other form's length is rejected as an invalid pre-shared key length, so clients from before the hybrid handshake fail to parse a hybrid address instead of retrying a handshake that cannot succeed. The pinned fixture records 2,622 address inputs (upstream goldens, handcrafted CBOR edge cases, hybrid addresses and seeded mutations of both), key derivations, meow packets and pre-shared-key text from that revision. Every row must match byte for byte, including the re-encoded address.

## Validation

- `python3 scripts/references/fixtures.py check tailcat` rebuilds `Validation/Interop/TailcatReference` with the pinned Go compiler and verifies `Tests/TailcatTests/Fixtures/ReferenceCases.swift` and its resources.
- `TailcatTests` (`ReferenceCaseTests`, `AddressTests`) port Go's address, wire and meow tests and compare every fixture row.
