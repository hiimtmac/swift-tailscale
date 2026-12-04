# Congestion control and loss recovery

Limit how fast a TCP sender transmits, detect lost segments and recover from them with CUBIC, NewReno and SACK.

## Overview

A TCP receiver acknowledges the contiguous prefix it has received, and the sender keeps unacknowledged bytes for retransmission. Two independent limits restrict new data: the receiver's advertised window protects its buffers, and the *congestion window* (cwnd) protects the network. Both are reduced by the bytes already in flight, so a poll never treats itself as permission to send another full window.

CUBIC (RFC 9438) starts in slow start, growing cwnd as data is acknowledged. Three duplicate ACKs, or SACK evidence of a hole, signal a lost segment and trigger fast retransmission. A retransmission timeout (RTO) signals a worse stall and restarts from one segment. After recovery, CUBIC grows cwnd along a cubic curve in time around the window where loss occurred, using a Reno-friendly estimate when that is larger. The RTT estimator supplies the curve's look-ahead and the timeout. An idle sender gains no credit merely by waiting.

`TCPCubic` and `TCPRTTEstimator` are plain values inside each `TCPConnection`. They never allocate a task or read wall time; the connection passes the injected clock's elapsed `Duration`. Rust stores the same state in its socket behind an `AnyController` enum; the wrapper exposes no algorithm switch. Swift uses the concrete CUBIC value (difference N7).

## CUBIC

| Parameter | Value |
| --- | --- |
| Initial cwnd | 2,048 bytes |
| Initial MSS for the curve | 1,024 bytes, then the negotiated MSS |
| β (multiplicative decrease) | 0.7 |
| C (curve constant) | 0.4 × MSS |
| ssthresh floor | 2 × MSS |

- **Slow start** grows cwnd by at most one MSS per ACK, capped by the peer's largest advertised window. With byte counting (node only, below) it grows by every acknowledged byte.
- **Congestion avoidance** evaluates the curve at microsecond resolution and takes the larger of the cubic target (looking one RTT ahead, at most 1.5 × cwnd) and the Reno-friendly estimate.
- **Fast loss** sets ssthresh to 0.7 × flight (at least 2 MSS), cwnd to ssthresh + 3 MSS, applies fast convergence to the remembered maximum, and inflates cwnd by one MSS per further duplicate ACK until new data is acknowledged.
- **RTO** sets cwnd to one MSS. ssthresh is taken from the flight only on the first timeout of an episode; repeated timeouts keep it until new data is acknowledged.
- A zero-length ACK never ends recovery.
- **Idle periods** slide the curve's epoch forward when transmission resumes instead of growing cwnd.

`TCPCubic.cubeRoot(_:)` reproduces smoltcp's bit-level estimate and one Newton step, so the controller needs no platform math library.

## RTT and the retransmission timeout

The estimator keeps smoltcp's integer arithmetic: the first sample sets SRTT and RTTVAR = sample / 2; later samples use the 7/8 and 3/4 weights with rounding. RTO is SRTT + max(5 ms, 4 × RTTVAR), bounded below by the minimum (1 s by default) and above by 60 s, starting at 1 s. Each timeout doubles it up to 60 s; after three consecutive backoffs the estimator forgets its samples.

Karn's rule applies: any retransmission cancels the pending sample, because an ACK after a retransmission cannot say which copy it acknowledges. Fast retransmission does not double the timeout. Wider integer intermediates avoid overflow for long-suspended processes while keeping the reference's rounding.

## Loss recovery

These rules apply to every stack, including the default configuration:

- **NewReno partial ACKs** (RFC 6582). Fast retransmit records the send edge as the recovery point. Until the cumulative ACK reaches it, each partial ACK retransmits the next hole without another window cut.
- **SACK-bearing duplicates** count toward the three-duplicate threshold even when the window changed. smoltcp counts only unchanged-window duplicates, but receivers such as gVisor shrink the window while buffering out-of-order data, exactly when loss occurs.
- **SACK loss detection** (RFC 6675 `IsLost`). Three segments' worth of SACKed bytes above the cumulative ACK marks its hole lost, because receivers that coalesce ACKs rarely produce three separate duplicates.

### Recovery after a timeout

After an RTO the connection rewinds `sendNext` to the cumulative ACK, sets cwnd to one MSS and clears the fast-recovery point. While the timed-out flight is resent, SACK and duplicate-ACK evidence from that same flight would otherwise start a *new* fast recovery and take ssthresh from the tiny rewound flight (cwnd 2 MSS + 3 MSS, the values the Go v1.104.5 RACK commit reports for gVisor). RFC 6582 §3.2 step 4 and RFC 6675 §5.1 forbid a new recovery phase until the ACK covers the data outstanding at the timeout.

- **`timeoutRecover`.** An RTO records the highest sequence sent. Until the cumulative ACK reaches it, SACK and duplicate-ACK evidence resends the hole at once but starts no fast recovery and changes no ssthresh: one congestion response per loss event. A repeated timeout keeps the higher original bound. Linux's Loss state behaves the same way; gVisor records the bound as `FastRecovery.Last` but waits for the next timeout.
- **`pathChangeEdge`.** A relay↔direct path change records the send edge and clears `timeoutRecover`. Until the ACK reaches that edge, an RTO does not arm the guard. The fresh congestion state has an unbounded ssthresh, so losses on the new path are the only signal that sets a threshold, and they start ordinary recovery.

`TCPTimeoutRecoveryTests` scripts an eight-segment flight for both cases. The scripted path change shows only that the guard is cleared, not that it helps on a real path change. The change was adopted for correctness, not throughput.

## Node loss recovery

``NetstackConfiguration/nodeRuntime`` turns on gVisor- and Linux-style recovery that smoltcp lacks. Setting ``NetstackConfiguration/tcpOutOfOrderRuns`` enables the receiver and sender extensions together:

| Behavior | Default stack | Node |
| --- | --- | --- |
| Minimum RTO | 1 s | 200 ms (gVisor `MinRTO`) |
| Out-of-order receive runs | 4 | 32 |
| SACK blocks per ACK | 1 | 4 |
| Tail-loss probe (RFC 8985) | Off | After max(2 × SRTT, 25 ms) without an ACK, never later than the RTO |
| Lost-retransmission resend (RFC 8985 §6.2) | Off | A retransmitted hole still unacknowledged one probe timeout later is resent |
| Byte counting (RFC 3465) | Off | Growth by every acknowledged byte |
| Receive window by path | Ring free space | 64 KiB while relayed, up to 512 KiB direct (<doc:TCPCongestionControl#Path-changes>) |

A tail-loss probe sends new data if the window allows, otherwise the last in-flight segment. A SACK reply to it that leaves the cumulative ACK unchanged proves the head was lost and starts fast recovery (RFC 8985 §7.4). Probes never arm in `SYN-SENT` or `SYN-RECEIVED`, and any segment built consumes a pending probe: a lost SYN once armed a probe that built another SYN on every poll until memory ran out. The 25 ms floor exists because 10 ms fired spuriously under eight-stream queueing.

### Path changes

When a peer's path switches between DERP relay and a direct UDP path, the node calls ``UserspaceStack/pathChanged(direct:toward:)`` with the peer's overlay addresses. For connections to those addresses it:

- restarts CUBIC and the RTT estimator, keeping the peer window and RTO floor, so a connection that started over DERP does not carry the relay's loss-reduced window onto the direct path; switches between two direct endpoints keep their state;
- sets the receive-window limit: relayed peers are offered the fixed 64 KiB ring, because larger bursts overflow the DERP server's 32-packet client queue, while direct peers' receive rings may grow to ``NetstackConfiguration/tcpDirectReceiveBufferLimit`` (512 KiB). Lowering the limit never retracts a right edge already advertised (RFC 9293 §3.8.6.2.2).
- on a fallback from direct to DERP, resends data in flight from SND.UNA at the next poll instead of at the pending, backed-off retransmission timeout (N13 below). A move to a direct path resends nothing: relayed data is still arriving.

Mutate connection fields only inside ``StackInterface`` methods. In Swift 6.4.1 an actor method that mutated a field of a `~Copyable` element of a `UniqueArray` reached through the actor's stored `~Copyable` property freed the element's live ring (ASan heap-use-after-free). The same mutation inside a `mutating` method of the stored struct is clean, as are actor-level reads. `UserspaceStack.close()` uses `closeAllUDP()` for the same reason. Remove the indirection once a standalone package with that pattern (an actor method mutating such an element) runs clean under `swift test --sanitize=address` in debug and release on a newer toolchain.

## Reference behavior

The controller and RTT estimator port smoltcp 0.14.0. They were checked against tailscale-rs `0d41a6ff725c00c1b16c2f883e61f464243effc9`, where `f4781c480e8d1376aed89f737beefe7425e8b866` had enabled `socket-tcp-cubic`. With that feature, `AnyController::new()` prefers CUBIC, then Reno, then none, and the wrapper's stream and listener construction do not override it. The pinned v0.7.1 wrapper no longer selects the feature, so its effective controller is `NoControl`; Swift keeps CUBIC (N7 below). The 0.13.1 → 0.14.0 changes Swift carries are: flight subtracted from the congestion allowance; distinct loss, RTO and duplicate-ACK events; the ACK-driven RFC 9438 curve replacing the 100 ms periodic update; separate fast and timeout recovery; zero-MSS and tiny-MSS handling; and dropping out-of-window resets. The Reno redesign and segmentation offload are not selected by the wrapper.

### N2 NewReno and SACK recovery

smoltcp retransmits once per three unchanged-window duplicate ACKs, so after a burst loss every later hole waits for an exponential timeout. Swift adds NewReno partial-ACK retransmission and SACK-based duplicate and loss detection to the default stack (<doc:TCPCongestionControl#Loss-recovery>). The node needs them for its 64 KiB rings over DERP, whose queue drops bursts. They change recovery only; the ported smoltcp tests, including `test_retransmit_timer_restart_on_partial_ack`, pass unchanged. `TCPNewRenoRecoveryTests` and `TCPSACKReceiverTests` cover the additions.

### N3 node recovery

smoltcp has a 1 s RTO floor, four receive runs, one SACK block and no tail-loss probe; Go's gVisor stack uses a 200 ms floor and RACK/TLP. The node follows gVisor and Linux (<doc:TCPCongestionControl#Node-loss-recovery>), adds the post-timeout rule in <doc:TCPCongestionControl#Recovery-after-a-timeout>, resets congestion on relay↔direct changes (neither reference does), and bounds listeners and orphans (<doc:TCPStreams#Socket-lifetime-on-the-node>): failed or abandoned handshake slots are reaped without an accept call, and closing a listener aborts its incomplete handshakes. The default configuration keeps smoltcp's recovery values; its listener bounds are N11 (<doc:TCPStreams#N11-default-listener-bounds>). `TCPLossRecoveryTests`, `TCPTailLossProbeTests`, `TCPPathResetTests`, `TCPReceiveWindowTests` and `TCPListenerMemoryTests` cover the node behavior.

### N7 CUBIC is retained

tailscale-rs v0.7.1 (#480) removed the wrapper's `socket-tcp-cubic` feature so the crate's no_std publishing build succeeds; smoltcp's CUBIC needs `std`, the same defect the reference tooling's `--native-std` option works around. smoltcp then selects `NoControl`, which limits a sender only by the receiver's window.

Swift keeps CUBIC. It is standard TCP behavior, backs off on congested or shared paths, and was the reference's own behavior until a packaging constraint removed it. The difference changes sending rate under loss or queueing only; segment formats, ACK and RTO rules and interoperability are unchanged. The native-std netstack reference selects `smoltcp/socket-tcp-cubic` explicitly, so the transcripts Swift is checked against keep a CUBIC sender. Stock v0.7.1 Rust drivers, such as the four-way and TCP-application references, run without congestion control: compare their throughput only with their revision named, and do not attribute a change since `f75435f` to Swift.

Remove this difference when the reference selects a congestion controller again; then compare its controller with Swift's and regenerate the transcripts without the explicit feature.

### N13 prompt resend on relay fallback

A peer falls back from a direct path to DERP when its direct path stops answering, so the data in flight was sent on a path that is gone. smoltcp keeps the pending retransmission timeout, which by then has backed off: in the Tailcat path-change interop (`scripts/interop/live.py run tailcat-recovery --scenario path-kernel`, a silent 14-second UDP outage) a Swift sender resumed at 20.6 s, its next doubled timeout, 6.1 s after the switch to DERP at 14.5 s, while gVisor senders resumed at 15.5 s. Neither reference resends on a path change; gVisor is not told of magicsock's path at all. Swift makes the pending timeout due at once when ``UserspaceStack/pathChanged(direct:toward:)`` reports the relay, and the ordinary timeout path resends from SND.UNA on the new path. The measured stall fell from 12.6 s to 6.5 s (Go→Go: 7.5 s). It applies to the node and Tailcat alike. `TCPPathResetTests` fails without it.

## Validation

`TCPCubicTests` ports the seven 0.14 CUBIC tests with their original paths, inputs and assertions; with the two recovery tests in `TCPTimingTests`, all nine are represented. The cube-root test keeps inputs `1..<1_000_000` stepping by 99 and the relative-error bound `0.0005`, checked against an independent bisection. `TCPCongestionSocketTests` ports the flight-limit, fast-retransmit and partial-ACK timer regressions; the first two select Reno upstream and are run with Swift's CUBIC (the controller the native-std reference selects explicitly; N7), as their display names say. The partial-ACK test keeps the six-byte MSS, the `abcdef012345` payload, and no retry at 2,399 ms with a retry at 2,400 ms.

`Tests/NetstackTests/Fixtures/TCPCongestionTranscripts.swift` compares 33 scenarios and 8,313 events: four MSS values, four RTT samples, 100 µs and 100 ms spacing, slow start, fast loss, duplicate, zero and partial ACKs, repeated timeouts, idle resumption, sequence wrap, retransmission ambiguity, backoff saturation and fresh sampling. Each event compares the exact integer cwnd, measured RTT, timeout and sample validity. The generator compiles a standalone tool from the unchanged controller sources and an exact excerpt of the private RTT code, with an inert logging macro, so the expected values are not reimplemented in Python.

```sh
python3 scripts/references/build-netstack-reference.py --native-std
python3 scripts/references/fixtures.py check tcp-congestion
```

Throughput under delay, rate limits and loss is measured with the application harness in <doc:ApplicationValidation>.
