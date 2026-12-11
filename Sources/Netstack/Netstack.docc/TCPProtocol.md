# The TCP state machine

Process TCP segments and decide what to transmit, following smoltcp 0.14.0's socket rules under an injected clock.

## Overview

Each connection is a `TCPConnection`: a noncopyable value inside ``StackInterface`` that owns a receive ring with its out-of-order ranges, a transmit ring, sequence numbers, timers, the RTT estimator and the congestion controller. It is synchronous. No timer owns a task; the runner asks every connection for its earliest deadline, sleeps on the injected clock and polls again (<doc:PacketBoundary#Addresses-and-the-runner>). Deadlines are `Duration`s from the runner's clock epoch.

The connection implements the eleven RFC 9293 states. Sequence numbers wrap modulo 2³². Ordering uses the sign of the 32-bit difference, which is valid because live windows stay below half the sequence space. SYN and FIN each consume one sequence number although neither carries an application byte.

## Matching a segment to a socket

The interface parses the IP and TCP headers, validates the checksum, rejects unspecified addresses, zero ports and invalid control-flag combinations, then finds the owning socket:

1. a connection bound to the segment's exact 4-tuple;
2. otherwise a listening socket on the destination, for a SYN without ACK or RST.

A segment no socket accepts gets a reset, unless it is itself a reset or a raw socket handled it. Raw sockets still see TCP traffic (<doc:IPInterface#Raw-sockets>).

Initial sequence numbers in the default configuration come from the deterministic sPCG32 stream that the wrapper's zero-seeded interface configuration produces, so transcripts are reproducible.

**N15**: that stream is the same on every installation, so one observed sequence number predicts every later one, which helps an off-path sender forge segments or complete a handshake blind. ``NetstackConfiguration/nodeRuntime`` (the node, Tailcat) and the browser session set ``NetstackConfiguration/randomizesTCPSequences`` and follow RFC 6528 §3, as gVisor does: the sequence is a keyed hash of the 4-tuple and a per-stack random secret (Swift's SipHash `Hasher`) plus a clock ticking every 4 µs, so it is unpredictable off path yet still advances for a reused 4-tuple. Exploiting the old stream required a forged overlay source, which WireGuard's allowed IPs block for ordinary peers; subnet routers, exit nodes and Tailcat forwarding are where it mattered. `TCPSequenceTests` covers both modes. RFC 5961 reset and SYN hardening (exact-match resets with challenge ACKs) is N17 below.

**N16**: smoltcp drops a segment whose ACK is older than SND.UNA, payload included. Reordering, routine around a DERP/direct switch, then cost a bidirectional stream (HTTP/2, gRPC, SSH) a retransmission and a congestion cut. Swift follows RFC 9293 §3.10.7.4: it ignores the old ACK and its window and keeps the data; a stale ACK without data is still dropped. Twenty-two pinned smoltcp transcripts probe exactly this in FIN_WAIT_2 and TIME_WAIT; `TCPDifferentialTests` lists them, requires the same TCP state, and stops comparing each at its divergence. `TCPReceiveCorrectionTests` covers the data, ACK and window rules, and a related correction: when a zero window reopens with data still in flight, the retransmission timer that persist cleared is re-armed.

**N17**: smoltcp resets a connection for any RST in the receive window and for an in-window SYN-ACK, ignores other SYNs on an established connection and accepts an arbitrarily old ACK as merely stale, so a blind attacker who guesses a sequence number within one window can tear the connection down. Swift follows RFC 5961, as gVisor and Linux do:

- §3.2 (and RFC 9293 §3.10.7.4, every state but SYN-SENT): only an RST at exactly RCV.NXT resets; another in-window RST gets a challenge ACK, which a genuine peer answers with an exact RST.
- §4: any SYN in ESTABLISHED, FIN-WAIT-1/2, CLOSING, CLOSE-WAIT or LAST-ACK, in or out of the window and with or without ACK, gets a challenge ACK and changes nothing. SYN-RECEIVED and TIME-WAIT keep their existing handling.
- §5.2: a segment whose ACK is older than SND.UNA minus the largest window the peer has advertised (`maximumRemoteWindow`, Linux `max_window`) is dropped with a challenge ACK; within that bound N16 applies.

Challenge ACKs share the existing limit of one per second per connection; RFC 5961 §7 also suggests a global limit, which is not implemented. `TCPChallengeACKTests` covers each rule. In 146 pinned smoltcp transcripts the probe is such an RST, SYN or SYN-ACK; `TCPDifferentialTests` requires each to emit smoltcp's packets plus exactly one challenge ACK, in smoltcp's state or in the state smoltcp abandoned by resetting, and stops comparing it there.

## Receiving

The receive path validates the acknowledgment and the segment's place in the advertised receive window before changing any state. It covers:

- simultaneous open and the `SYN-SENT` rules for unacceptable ACKs and resets;
- duplicate and partial ACKs, and ACKs beyond what was sent, which get a rate-limited challenge ACK (at most one per second);
- reset validation;
- in-window trimming of data that overlaps the window edges;
- immediate acknowledgement of retransmitted or out-of-order data.

Data is assembled by `TCPReceiveBuffer`. It tracks out-of-order ranges, four by default (smoltcp's `ASSEMBLER_MAX_SEGMENT_COUNT`) and 32 on the node. Insertion merges overlap before committing either coverage or bytes, and is transactional: a segment that would need more ranges is rejected without overwriting saved bytes. A FIN cannot jump a hole; it is ignored until the missing prefix arrives and the peer retransmits it.

The accepted window is clamped to the ring's free space. SYN and SYN-ACK windows are unscaled (RFC 7323 §2.2), so a scaled right edge computed from them could otherwise exceed the ring.

## Transmitting

A poll sends data limited by the peer's receive window *and* the congestion window, each minus the bytes already in flight, and by the MSS. It applies:

- Nagle's rule: a short segment waits while data is in flight, unless no-delay is set or FIN is due;
- zero-window probes, starting at the current RTO and doubling to 60 seconds;
- fast retransmission and exponential retransmission backoff (<doc:TCPCongestionControl>);
- window updates once the window would at least double;
- delayed ACKs: 10 ms, or immediately once more than one MSS is unacknowledged.

`TIME_WAIT` lasts 10 seconds unless ``NetstackConfiguration/tcpTimeWaitSeconds`` selects another length; an out-of-window segment restarts it. The MSS sent in a SYN is the MTU minus 40 bytes (IPv4) or 60 bytes (IPv6). Segments normally fit the MTU before IP emission; an oversized one goes through the interface's fragmentation path. Each emitted packet advances the shared IPv4 fragment identifier, as smoltcp does for every dispatch.

`TCPSegment.encode` writes the IP and TCP headers and payload once into the final `Packet` through `PacketBuilder`, including option padding and both checksums.

## Options

`TCPSegment` frames options itself and delegates known kinds to the `Wire` module's semantic decoder. smoltcp skips well-formed unknown options, while the `Wire` iterator stops at them; framing here keeps the reference behavior without changing `Wire`.

- The last occurrence of an option wins.
- A zero MSS is ignored; a nonzero MSS below 48 is raised to 48.
- Window scale is clamped to 14. Without the peer's scale option, the local shift is zero.
- SACK is negotiated in the handshake. The default stack sends one SACK block per ACK, the node four (newest first, RFC 2018). Incoming SACK blocks feed loss detection (<doc:TCPCongestionControl#Loss-recovery>).
- Timestamps are parsed and validated but not enabled, as in the wrapper's configuration.

Configurable keepalive and idle timeouts, timestamp generation, segmentation offload and controller selection are not exposed by the wrapper. The node's fixed liveness bounds and accepted-connection keepalive are reference difference N14 (<doc:TCPStreams#N14-liveness-bounds>); no other configuration exists for them.

## Address loss

If the local address of a connection disappears from the interface, the next poll replaces the connection with a fresh closed one and wakes its callers, even though no packet is emitted.

## Reference behavior

The state machine ports smoltcp 0.14.0 `socket/tcp.rs` as selected by tailscale-rs v0.7.1. Loss-recovery extensions are described in <doc:TCPCongestionControl#Reference-behavior>.

### N4 LAST_ACK window reopening

Swift lets a changed peer window release queued bytes in `LAST_ACK` even when the ACK does not advance. In smoltcp 0.14.0 (selected by tailscale-rs from `0d48666ef2ada452cb06cd59c868f0c97978a36e`, where it was reproduced, through v0.7.1), the `LAST_ACK` handler returns a challenge ACK before updating the window, so after a peer reopens a zero window the queued tail waits for the one-second zero-window probe. Reproduction: accept a connection, receive a peer FIN advertising a zero window, queue `tail`, close the local send half, then receive a valid ACK with the same acknowledgment number and a 64-byte window. Polling at 2 ms emits no data; the 1 s zero-window probe sends one byte, and its acknowledgment releases the remaining three bytes and FIN.

Go's gVisor (`a6f909f08a7250c080b5b70f3513e8b27b75f64a`, with the separately recorded recovery patch) updates the sender window before checking acknowledgment advancement (`pkg/tcpip/transport/tcp/snd.go:1617`); closing states reach sender processing in `connect.go:1369–1391`. That is a source observation, not a Go runtime reproduction. Swift applies the window only when bytes remain queued; an unchanged duplicate and a FIN with no data keep their challenge responses, and invalid ACKs still fail earlier validation. No broader TCP state policy changes.

The Hummingbird slow-reader workload that exposed it paused 1 s before its last 63 body bytes, and the isolated correction restores its roughly 0.269 s total. `TCPLastAckWindowTests` covers both Nagle settings. Replay the Rust wire transcript `Validation/References/Netstack/tcp-last-ack-rust.json` with:

```sh
python3 scripts/references/build-netstack-reference.py --native-std --last-ack-window
```

### N12 pure ACKs at the right edge

Found in Tailcat path-change testing. Swift accepts a pure ACK (no RST, SYN or FIN, no payload) whose sequence number equals the right edge of an open receive window, `RCV.NXT + RCV.WND`, and processes its acknowledgment. smoltcp 0.14.0 (`socket/tcp.rs:1740`) applies RFC 9293's strict `SEG.SEQ < RCV.NXT + RCV.WND` and answers such a segment with an ACK without reading its acknowledgment field.

A sender that filled the whole advertised window and lost that data keeps SND.NXT at the right edge while it recovers, so each of its pure ACKs carries that sequence number. gVisor (`a6f909f08a72`, `pkg/tcpip/header/tcp.go` `Acceptable`: "rcvWnd is incremented by 1 because that is Linux's behavior despite the RFC") and Linux's `tcp_sequence` accept it. In the Tailcat path-change interop (`scripts/interop/live.py run tailcat-recovery --scenario path`) a Go client streaming through a Swift echo server lost a full 512 KiB window when direct UDP stopped. The Swift server then rejected every Go acknowledgment for its echo data, its send ring stayed full, the echo stopped reading, and the stream advanced one retransmitted segment per exponentially backed-off timeout: no completion within three minutes in each of four runs.

Segments with a payload, RST, SYN or FIN keep smoltcp's test, and a closed window still accepts only a pure ACK at `RCV.NXT`. The frozen transcripts below have no pure ACK at the edge and still match. `TCPRightEdgeACKTests` fails without the change.

## Validation

`Tests/NetstackTests/Fixtures/TCPTranscripts.swift` holds 1,496 frozen Rust transcripts with 7,034 actions. After each action they compare the state, queue lengths, operation outcome and every emitted packet. They cover both address families, every active state, invalid ACK/sequence/control combinations, simultaneous open, wraparound, unknown and malformed options, window boundaries, retries, Nagle and half-close. `TCPHostileTests` replays saved ingress packets with prefixes and checksum-valid mutations while checking MTU and buffer bounds. Ported smoltcp tests keep their names for handshake, window scaling, MSS, FIN/reset, buffers and RTT. A finite corpus does not prove complete TCP conformance.

```sh
python3 scripts/references/build-netstack-reference.py --native-std
python3 scripts/references/fixtures.py check tcp-state
```
