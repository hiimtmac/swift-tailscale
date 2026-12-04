# The hybrid post-quantum handshake

tailscale/wireguard-go's experimental handshake that adds ML-KEM-768 to WireGuard's X25519 Noise exchange, selected per peer.

## Overview

WireGuard's handshake (<doc:WireGuardHandshake>) derives its session keys from X25519 Diffie-Hellman operations. An attacker who records traffic today and later has a large quantum computer could recover those keys. The optional pre-shared key protects against that only while the key stays secret. The hybrid handshake adds a *key encapsulation mechanism* (KEM): the initiator sends a fresh ML-KEM-768 (FIPS 203) encapsulation key, and the responder encapsulates a random 32-byte secret to it. Breaking the session then needs both X25519 and ML-KEM broken, so recorded traffic stays confidential even if X25519 falls.

The construction is `Noise_IKhfs+psk2_25519+MLKEM768_ChaChaPoly_BLAKE2s`, from `tailscale/wireguard-go` `v0.0.0-20261117232807-a1800e9c5305` (`device/noise-protocol.go`, commits `9d89615` and `370747c`). tailscale-rs has no hybrid handshake. Tailscale v1.106.0 and later enable it toward peers whose map entry reports capability version 152 or later, unless control sets `nodecap.DisableHybridHandshakes` in that peer's capability map (`peerUsesHybridHandshakes` in `ipn/ipnlocal/node_backend.go`). Only the peer's own entry is consulted. Headscale v0.29.7 and earlier report the receiving node's version for every peer, so a v1.106 peer would treat any node as hybrid-capable; Tailscale's control and Headscale v0.29.8 report each peer's own version.

``PeerConfig/hybrid`` selects the handshake per peer. Tailcat's `--hybrid` servers and their clients select it for every peer. Since 2026-12-03 the node and the browser advertise version 152 and select it per peer from the control map, as Go v1.106 does: hybrid with peers at 152 or later that control has not opted out, classic with older peers.

## Changing the type

Full maps, deltas and patches can change a peer's selection without changing its key. As with wireguard-go's `Peer.SetHybridHandshake`, the change only reconfigures the peer: established and tentative sessions continue, and the next initiation, retry or response uses the new type. An attempt sent before the change cannot finish, because a response must match the peer's current type as well as the attempt's (wireguard-go's `ConsumeMessageResponse`); the attempt's retry, 4.5–5.5 s later, uses the new type. Initiations of the old type are dropped.

## The exchange

The initiation keeps every IKpsk2 step and adds one. After the ephemeral-static Diffie-Hellman operation, the derived key seals the 1,184-byte encapsulation key with nonce zero, then the initiator's static key with nonce one. The key is used for exactly two messages, which `StateWithSecondNonce` (in `Noise`) enforces: it can only be consumed by one operation with nonce one. The response keeps its ephemeral-ephemeral key to seal the 1,088-byte KEM ciphertext. The KEM secret is then mixed into the chaining key (WireGuard's KDF1), before the static-ephemeral operation and the pre-shared key. The protocol name, and so the initial hash and chaining key, differ from IKpsk2's, so the two handshakes cannot be confused.

| Message | Classic | Hybrid | Layout difference |
| --- | --- | --- | --- |
| Initiation | 148 bytes | 1,348 bytes | 1,200-byte sealed encapsulation key after the ephemeral key |
| Response | 92 bytes | 1,196 bytes | 1,104-byte sealed ciphertext before the empty payload |

MAC1 and MAC2 still cover the whole message before them, so the cookie and under-load defenses (W8) apply unchanged at the larger sizes.

There is no fallback between handshake types. A peer configured for one type drops the other's initiations, and an attempt of one type rejects the other's responses with ``TunnelHandshakeError/wrongHandshakeType``, as wireguard-go's `ConsumeMessageInitiation` and `ConsumeMessageResponse` do.

## Retries

wireguard-go marks a retried hybrid initiation by setting the top bit of the little-endian type field, the high bit of the last reserved byte (``HandshakeRetry``). A responder echoes the mark in its response. The mark has no cryptographic protection; it only lets a sender route retries differently. Go's magicsock copies a batch containing a retried handshake to DERP even while a direct path is selected (`forceMirror`), because a direct path's MTU may not carry 1,348 bytes. `OutboundUnderlayRouter.routeMirroringRetries` does the same for timer-dispatched output.

## Ownership

The ML-KEM keys are native swift-crypto `MLKEM768` keys, or CryptoKit's on Apple 26, behind `CryptoPrimitives` owners. `MLKEMDecapsulationKey` and the pending `HybridSentHandshake` are noncopyable: a successful finish destroys the ephemeral X25519 and ML-KEM keys together, and a failed one keeps them for the next response, as with `SentHandshake`. KEM shared secrets are `SymmetricKey` owners, which Linux Crypto erases. A received encapsulation key gets the FIPS 203 modulus check as soon as it is decrypted, as Go's `NewEncapsulationKey768` does. `MLKEMEncapsulationKey` runs that check itself, because CryptoKit accepts an out-of-range key and rejects it only when it encapsulates. Hybrid messages keep their Noise fields on the heap, so ``Message`` stays smaller than the classic 148-byte initiation it already holds inline. The transport hot path is unchanged.

## Reference behavior

Reference difference **W10** is a Go-led extension: tailscale-rs has no hybrid handshake. Swift follows wireguard-go's construction, sizes, retry mark and mirroring. One choice differs. wireguard-go ignores the retry bit on every message type, though it only sets it on hybrid handshakes. Swift accepts it on initiations and responses only, and keeps the W3 reserved-byte gate for cookie replies and transport data, as Rust does. wireguard-go's metrics counters are not ported.

## Validation

`scripts/references/fixtures.py write hybrid-handshake` runs the pinned fork's own `device` code in a scratch copy of the module. It uses Go's `testing/cryptotest` deterministic randomness and a fixed TAI64N clock (the only source change). `HybridHandshakeTests.swift` checks that:

- Swift rebuilds Go's initiation byte for byte from the recorded keys;
- Swift finishes the handshake with Go's response, and its session keys decrypt and reproduce Go's transport ciphertexts;
- a Swift responder accepts Go's initiation, and its response finishes Go's initiator state;
- Go's retry-marked initiation is accepted and its mark echoed;
- handshake types never cross;
- hybrid endpoints exchange data, with timer retries marked;
- a type change keeps established sessions, stops an earlier attempt from finishing, and retries with the new type, in both directions.

`HybridHandshakeSelectionTests` in `ControlTests` and `DataplaneTests` check Go's selection rule, its patch and delta updates, and the per-peer tunnel configuration through upgrades, opt-outs and downgrades. `HandshakeGuardTests` repeats the under-load cookie exchange at hybrid sizes. `UnderlayRouterTests` checks the mirroring. `MLKEMTests` checks implicit rejection and FIPS 203 key validation. The wire fuzzer re-MACs 1,348-byte inputs so they reach the hybrid parser. `scripts/interop/live.py run tailcat --hybrid` checks Go and Swift Tailcat both ways, direct and over DERP. wireguard-go's hybrid counters confirm that the handshakes completed.

Tailnet nodes, 2026-12-03: on a hosted test tailnet, Go v1.106.3 `tailscaled` completed hybrid handshakes with a Swift node advertising 152, direct and with `TS_DEBUG_ALWAYS_USE_DERP=1` (`wireguard_handshake_hybrid_initiator_completed` 1, classic counters 0), and HTTPS passed through the tunnel. Go v1.104.7 completed classic handshakes with the same Swift node. One node key upgraded in place from v1.104.7 to v1.106.3 and downgraded back reached HTTPS within about 1 s each time, hybrid after the upgrade and classic after the downgrade, so the Swift node changed that peer's type from control's updates. The browser suite runs the same exchange with the hybrid handshake in Firefox and Chromium, over the public DERP in `--network` mode. Control's `disable-hybrid-handshakes` attribute was not exercised live.

A hybrid exchange costs about 0.94 ms against the classic 0.69 ms, and more allocations.

```sh
python3 scripts/references/fixtures.py check hybrid-handshake
```

## Topics

### Handshake state

- ``Handshake``
- ``ReceivedHandshake``
- ``HandshakeRetry``

### Messages

- ``HybridHandshakeInitiation``
- ``HybridHandshakeResponse``
