# Recovering the UDP socket

Keep the node's UDP traffic flowing when a network change makes the kernel reject a send, by rebinding the same local address behind a stable owner.

## Overview

When a host loses its route or address, even briefly, sending UDP can fail with `ENETUNREACH` or a similar error. In SwiftNIO such a write error closes the datagram channel. NIO's async writer attaches no completion promise to each write, so the owner sees only an ordinary end of input or a generic closed-channel error, not the errno, and continuing to loop cannot revive a closed descriptor. Without recovery, a six-second address removal left the node's direct path permanently dead: traces showed `sendmsg` returning `ENETUNREACH`, the descriptor closing, and the network monitor later reporting the restored address and route to a socket that no longer existed.

``RecoveringUDPSocket`` owns successive sockets, called *generations*, for one local address, while everything above it, the STUN runner, path discovery and the outgoing packet producer in `DataplaneNative`'s `DirectUDP` and the node's direct transport, keeps running. There is still one socket per address family and no separate STUN socket, because a second socket would get a different NAT mapping.

## Generations

``RecoveringUDPSocket/runBatches(onRecovery:receive:)`` is the single structured runner. For each generation it installs a write observer, runs the socket inside `executeThenClose`, and delivers each read cycle to `receive` as one batch. When the generation ends it decides:

| Outcome | Result |
| --- | --- |
| Cancellation | Throws `cancelled` |
| Transient error: `ENETDOWN`, `ENETUNREACH`, `EHOSTUNREACH`, `ETIMEDOUT`, `EADDRNOTAVAIL` (U3), `EPERM` (U4) or a segmentation rejection | Calls `onRecovery`, waits, rebinds |
| Any other failure of the socket's inbound stream (U5) | Calls `onRecovery`, waits, rebinds |
| Ordinary end of input, an error thrown by `receive`, or any other closing write | Throws it; the socket is finished |

``UDPRecoveryError/isTransient`` holds the transient list; a receive-side failure is recognized by where it arose, not by its errno. Before rebinding, the old generation has been joined and closed. The new socket binds the exact `SocketAddress` the first one had, including the allocated port, the address family and the IPv6 scope, so peers and the NAT see the same endpoint.

A bind may also fail transiently while the network settles. Binding retries the same transient errors; `EADDRNOTAVAIL` is what a specifically bound address returns while it is absent; permission errors and `EADDRINUSE` are terminal. If closing a socket fails, the runner throws `UDPRecoveryError.cleanup(primary:failure:)` with both errors rather than rebinding over a socket whose release was not confirmed.

## Backoff

The first retry waits 100 ms on the injected clock and each further failure doubles the delay, up to five seconds. The retry rate is bounded, but a lasting outage keeps retrying until the runner is cancelled. Receiving any datagram resets the delay to 100 ms; enqueueing a write does not, because a queued write does not show that the socket works.

Cancellation at any point joins the current socket, removes the backoff sleeper from the clock and closes a replacement socket whose bind completed after cancellation, so no descriptor outlives the runner.

## Sending during recovery

``RecoveringUDPSocket/send(_:)`` and ``RecoveringUDPSocket/send(contentsOf:)`` wait only for the first generation to be published, each sender with its own cancellation-aware waiter so cancelling one cannot wake another. Afterwards they use the current generation's writer. While a generation is being replaced they throw `unavailable`, and a write that fails because its socket closed reports the error that socket recorded. Nothing is queued or replayed: as in Rust, a datagram that cannot be sent is dropped.

## Observing closing writes

An outbound handler, installed first in each generation's pipeline, adds the missing completion information. It holds the last write of each flush and forwards it with a promise. A fatal write error closes the channel and fails every pending write with that error, and any failing write precedes the flush's last write, so one observed completion per flush is enough; attaching a promise and callback to every datagram is not needed.

An error is recorded only if the channel is already inactive. NIO marks the channel inactive before it fails the pending writes, so a closing error is distinguished from a per-datagram failure on a live socket. Errors such as `EHOSTUNREACH` or `EMSGSIZE` that drop one datagram on an active socket must not cause a later ordinary close to trigger a rebind. A receive or application error is recorded before scoped shutdown fails outstanding writes, so the first cause wins.

The only lock is a short `Mutex` holding a generation's recorded error, shared between the NIO event loop and the owner actor. Everything else is actor state or joined child tasks.

## Segmentation rejection

The kernel can reject a segmented send with `EINVAL` or `EIO`, for example when a segment exceeds the path MTU. The observer tracks flush groups that contain segmented writes; if such an error closes the socket while one is pending, it turns off the socket's ``UDPSegmentationOffload`` (normally ``UDPSegmentationOffload/shared``; tests inject their own) and records `segmentationRejected`, a transient error, so the socket rebinds and later sends use plain datagrams, as wireguard-go falls back. This applies even if another socket already turned offload off while this one still had segmented writes queued. A group that completes successfully retires that evidence, so an `EINVAL` or `EIO` on an ordinary write stays terminal.

## Accepted allocation tradeoff

Recovery costs allocations, and this tradeoff was accepted rather than hidden. In the controlled capture `udp-recovery-12-9-final` (Linux arm64, Swift 6.4.1, Tokio 1.53.3 for the Rust comparison), 256 checked 128-byte echo exchanges on loopback took:

| Variant | Median | Allocations | Requested bytes |
| --- | ---: | ---: | ---: |
| Raw scoped socket | 18.858 ms | 2,323 | 727,551 |
| ``RecoveringUDPSocket`` | 19.644 ms | 3,121 | 769,023 |
| Rust Tokio reference | 4.902 ms | about 262 | about 166,235 |

The timing cost, +4.17%, passes the unchanged 5% guard. The **798 added allocations per 256 exchanges fail the zero-added-allocation guard**; that failure is retained, and no threshold or baseline was changed. At that capture the observer attached a promise to every datagram; the cost covered those promises, their callbacks and the owner actor together, without isolating each. A later capture, taken when the workloads moved into the benchmark executable, still measured 2,868 against 3,666 allocations (+798). Rust allocation figures are cross-process estimates that include scheduler variation. The Swift and Rust socket adapters differ in scheduling and delivery channels, so the roughly fourfold gap is not a language limit.

## Reference behavior

Rust `crates/ts_runtime/src/direct.rs` (tailscale-rs v0.7.1) drops a failed send and keeps its receive loop running after `ENETDOWN`, `ENETUNREACH`, `EHOSTUNREACH` and `ETIMEDOUT`; other receive errors are terminal. Tokio keeps the same descriptor open, so Rust never needs to rebind. Swift classifies the same four errors as transient and drops sends the same way; rebinding, backoff and the `EADDRNOTAVAIL` bind retry exist only because NIO closes the channel. Rust has no unit tests for this policy. The segmentation fallback is part of reference difference U2 (<doc:UDPSocketDriver#Reference-behavior>).

**U3.** A receive failing with `EADDRNOTAVAIL` is transient as well. Go magicsock (tailscale.com v1.104.6, commit `56199fe8f`) retries such a read after 100 ms instead of ending its receive loop, because during a link change an interface can briefly have no IPv4 address (seen with macOS network extensions). Rust ends the receive loop. Swift rebinds with the backoff above, whose first wait is the same 100 ms.

**U4.** A send or receive failing with `EPERM` is transient. Local firewalls (an nftables or iptables output drop, for example) and endpoint security software reject datagram sends with `EPERM`, and NIO closes a datagram channel whose write fails with any errno other than `EMSGSIZE` or `EHOSTUNREACH` (`PendingDatagramWritesManager.swift` `isRecoverable`), so before U4 one rejected send ended the direct transport and stopped the node or Tailcat endpoint. Go magicsock (tailscale.com v1.104.5, `magicsock_notplan9.go` `shouldRebind`) treats a send's `EPERM` as healed by a rebind, throttled to one rebind per five seconds, and keeps the packet on DERP meanwhile; Rust's Tokio socket stays open and drops the send. Swift rebinds with the backoff above (100 ms doubling to 5 s) while DERP carries traffic. Found by the Tailcat recovery interop (`scripts/interop/live.py run tailcat-recovery --scenario path-eperm`).

**U5.** Every failure of the socket's inbound stream rebinds, whatever its errno. Go v1.106.0 magicsock keeps its UDP read loop running on every error except a closed socket (`254cb9a42`: retry after 100 ms, and report the receive path broken after 30 s of errors) and rebinds when a read fails with `EBADF` or `ENOTSOCK` (`54c415360`, seen on macOS and iOS), sharing a five-second throttle with write-side rebinds. Rust ends its receive loop on these errors, and before U5 so did Swift, which left the node without a direct path until it restarted. NIO ends the inbound stream on any read error, so Swift cannot keep reading the old descriptor; it rebinds the same address with the backoff above. An error thrown by the `receive` closure, cancellation and closure stay terminal, and write-side classification is unchanged. Two related points are not ported: Go's 30-second health report (Swift has no health tracker) and Go's write-side rebind on `EPIPE`/`ENOTCONN`. NIO reports a datagram write failing with `EMSGSIZE` as an error event while keeping the socket open; the read batcher drops that event, so only the oversized send is lost, as in Go, and the socket keeps running.

## Validation

`Tests/DataplaneTests/UDPRecoveryTests.swift` injects each transient read and closing-write error and checks that both directions resume on the same binding. It checks that every other receive error rebinds (U5) and that an error thrown by the receive handler stays terminal. It also covers terminal writes, ordinary closure, dropped datagrams on an active socket, repeated recovery, retry delays, terminal and transient bind errors, segmentation rejection, and cancellation at startup, during backoff and during a bind, using NIO test channels and a manual clock. `ConnectivityFailureReportingTests.swift` checks that a failed UDP child reaches the outer supervisor while its parent is blocked receiving.

The live check removes the direct IPv4 address and default route for six seconds during a TCP exchange and requires all five exchanges, the restored endpoint as Pong source and the updated STUN mapping:

```sh
python3 scripts/interop/live.py run connectivity --application tcp --scenario ipv4 --address-gap 6
python3 scripts/interop/live.py run connectivity --application tcp --scenario ipv4 --address-gap 6 --profile asan
python3 scripts/interop/live.py run connectivity --application tcp --scenario ipv4 --address-gap 6 --profile tsan
```

Live ASan runs keep the existing `ASAN_OPTIONS=detect_leaks=0` convention for live tests; unit-test ASan keeps its ordinary settings. The ordinary IPv4 address-replacement, IPv6, NAT and relay-only packet scenarios, and the ordinary UDP and TCP application scenarios, are the integration boundary for this socket owner.

`python3 scripts/interop/live.py run stun` (with `--profile asan` or `--profile tsan` for the sanitizer profiles) checks against pinned Go that STUN and ordinary traffic share one socket through address translation. These are Linux arm64/glibc results; Darwin, musl, Android and x86_64 have not been validated. `scripts/benchmarks/bench.py run udp-recovery NEW_CANDIDATE` reruns the socket comparison above.

## Topics

### Recovery

- ``RecoveringUDPSocket``
- ``UDPRecoveryError``
