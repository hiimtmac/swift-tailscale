# Tunnel timers

Decide when a session rekeys, expires, retries its handshake and sends a keepalive, using deadlines the caller sleeps on.

## Overview

WireGuard keys are short-lived. A session is replaced after two minutes of use, becomes unusable after three, and a handshake that gets no answer is retried every few seconds until it gives up. A *keepalive* is an empty transport packet that tells the other side the session is still in use.

None of these types start a task or sleep. Every timer reads an injected `Clock<Duration>`, so tests drive time explicitly, and each owner exposes its next deadline as a `TimeRange` from `RuntimeSupport`: a `start` before which nothing is due and an `end` by which it must run. The driver of ``Endpoint`` sleeps until the earliest `end`, may handle a range early once its `start` has passed so that wakeups coalesce, and must read the ranges again after every state change. A copied range is not an event token: a completed handshake's old range must not be used to start a new attempt.

## Policies

| Timer | Behavior |
| --- | --- |
| Rekey | Only the original initiator, when it sends or receives after the session is more than 120 s old, and only if no handshake is already running. Idle sessions never rekey. |
| Expiry | A session is unusable once `now > creation + 180 s`; at exactly 180 s it is still valid. ``Session`` checks expiry before every encrypt and decrypt, even if the cleanup wakeup is late. |
| Key cleanup | Due from expiry until expiry + 5 s. A wakeup exactly at expiry finds the session still valid, so the later end still removes it. |
| Rotation | A new session keeps at most the previous session's receive half, with its original age and replay history; the old sending key is dropped. |
| Retry | Each attempt is due 4.5–5.5 s after it was sent and uses a fresh initiation, ID and timestamp supplied by the caller. |
| Failure | One 90 s deadline from the first attempt covers every retry. A retry due at or after it drops the pending secrets and throws `timeout`; the endpoint then drops queued packets. A late wakeup sends one retry, not a burst. |
| Tentative responder | The session's age starts when the response is sent, not when it is confirmed, and expiry and cleanup apply while it waits. Confirmation keeps that age and the replay state. |
| Keepalive | Any authenticated transport packet, including an empty one, arms a 9–11 s wakeup. More received traffic while one is pending requests a single follow-up. Sending does not cancel it. Idle sessions have no keepalive timer. |

## Owners

``ReceiveSession`` stores its clock and creation instant beside its cipher and replay window; ``BidiSession`` answers lifetime questions through it. Both stay noncopyable. ``Session`` owns a peer's optional current ``BidiSession`` and optional previous ``ReceiveSession`` directly, routes each incoming receiver ID to one of them, and owns the peer's ``Keepalive``. ``Session/sendKeepaliveIfDue()`` returns a 32-byte encrypted empty packet when one is due. Rust keeps boxed session owners and scheduler cancellation handles; Swift's optional fields give the same unique ownership without a box.

``Handshake`` stores the retry range and the absolute failure instant inside the pending Noise state, so completing, replacing or abandoning an attempt removes its deadlines with it, and a rejected response keeps them. For a tentative responder, ``Handshake/nextDispatchRange`` reports the tentative session's cleanup range instead.

There are only a few deadlines per peer, so they are stored inline. The endpoint merges peers' ranges by taking the earliest start and the earliest end, the same rule as Rust's `ts_time`, instead of keeping a general scheduler with a handle per event.

`Keepalive` keeps a `pending` flag separate from its remaining wakeup range, which mirrors Rust's pending scheduler handle. An already-pending receive only sets the follow-up flag and returns, so it reads no clock and builds no instant; a private `schedule()` method holds the instant arithmetic for both the first arming and a follow-up.

## Toolchain constraints

- Swift 6.4 rejects some optional-chaining reads through borrowed generic noncopyable owners, so ``Session`` reads its optional current and previous sessions with explicit `switch` patterns instead. Ownership checking is not weakened. Revisit when an adopted toolchain accepts the chained form.

## Reference behavior

Reference difference **W4**. Swift keeps the pinned Rust keepalive triggers (tailscale-rs v0.7.1, `crates/net/protocol/ts_tunnel/src/endpoint.rs`) with one amendment: outgoing traffic does not cancel the timer, as in Rust, but only an authenticated packet that carries data arms it, as in Go (`tailscale/wireguard-go` `a1800e9c5305`, `device/receive.go` `timersDataReceived`). Go also cancels on any authenticated outgoing packet; Swift does not, so redundant keepalives remain possible.

The amendment replaced Rust's rule that empty keepalives arm the timer too. Under that rule two Swift (or Swift and Rust) peers that exchanged a single data packet then answered each other's keepalives every nine seconds indefinitely, and the initiator re-handshook every two minutes, contrary to the table above: `IdleKeepaliveTests` recorded 47 packets in 400 idle seconds, including three re-handshakes. With the amendment the responder sends one keepalive and both fall silent. A received keepalive still counts as a reply for W9 and may still trigger an initiator's rekey, as Go's `keepKeyFreshReceiving` does.

Reference difference **W6**. When a keepalive wakeup finds that the session has expired, Swift cancels the keepalive so that a later session arms it again. Pinned Rust fails the send but leaves its spent handle pending, so subsequent receives only set the follow-up flag and passive keepalives stop for that peer for good. Swift's `Keepalive` reproduces Rust's mechanics, and its unit test keeps that behavior; ``Session/sendKeepaliveIfDue()`` performs the correction. This is a Rust edge, not a separately demonstrated Go difference.

All other timer values and comparisons follow Rust, including the strict `>` at 120 and 180 seconds.

## Validation

`SessionTests.swift` runs the upstream `test_session_timers` with its 0/119/121/181-second inputs. `SessionLifetimeTests.swift` covers the exact 120/180-second boundaries for both roles, rotation and the responder's age. `HandshakeTimerTests.swift` covers retry, exhaustion and restart, early and late polls, cancellation on completion and invalid responses; it names the upstream endpoint tests it follows but tests only their timer transitions. `KeepaliveTests.swift` covers the Rust policy, rejected authentication, W6 (*A keepalive wakeup after session expiry lets a later session rearm*) and Rust's retained pending handle, plus a structured sleep on a manual clock whose cancellation removes the waiter.

`scripts/benchmarks/bench.py run tunnel-timers NEW_CANDIDATE` compares timer bookkeeping with a kernel extracted from the pinned Rust endpoint.

## Topics

### Timers

- ``Session``
- ``Keepalive``
