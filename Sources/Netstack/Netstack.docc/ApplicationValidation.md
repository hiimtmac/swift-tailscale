# Validating with real applications

Run curl, iperf3 and persistent encrypted TCP streams through the userspace stack, and compare them with the pinned Rust stack under the same conditions.

## Overview

Transcripts and unit tests compare individual segments. Real applications add what they cannot: kernel TCP peers with their own timers and windows, bursts, long transfers and independent byte accounting. Two harnesses provide that evidence. Both are development tools; neither adds a production TUN backend, host route or public adapter.

## curl and iperf through a TUN device

`scripts/interop/interop-netstack-device.py --applications` reuses the isolated Linux TUN device from <doc:IPInterface#Validation>:

```text
curl / iperf3 (Linux TCP)
    → isolated TUN → loopback UDP packet bridge
    → Swift UserspaceStack TCP listener
    → scoped byte-stream forwarder → NIO TCP
    → local HTTP / iperf3 server (Linux TCP)
```

The forwarder terminates TCP inside the userspace stack, so sequence numbers, ACKs, windows, retransmissions and closure all belong to `Netstack`; NIO only sees application bytes. `Validation/Interop/InteropSupport/TCPApplicationForwarder.swift` opens IPv4 and IPv6 listeners on ports 8080 and 5201 with four joined accept workers each, enough for iperf's control connection and two data streams. It keeps the default 16 KiB rings and 1,280-byte MTU, handles partial sends in both copy loops, and turns EOF in either direction into the matching half-close while the other direction finishes. Readiness and deadlines use the runner's injected clock.

`scripts/tcp_applications.py` runs eight checks per implementation and profile:

- IPv4 and IPv6 curl GET of 262,144 bytes, compared against a fixed pattern with HTTP 200 and the exact length;
- IPv4 and IPv6 curl POST of the same pattern, echoed and compared again;
- IPv4 and IPv6 iperf3 with two concurrent streams and 16 KiB writes, forward and reverse.

Process exit alone never passes a check. The runner also checks MTU, stack readiness, application results and graceful adapter shutdown, and keeps raw output, bodies, server logs, packet counts, commands, hashes and partial results on failure. curl proves content integrity; iperf only supplies sender/receiver byte counts.

### iperf accounting

iperf 3.16 ends a byte-target run when either aggregate sent **or** received bytes reach the target, then tears down data sockets without draining them to EOF. A successful iperf exit and its sender count therefore do not prove delivery, so the harness asserts on receiver bytes:

| Mode | Assertion |
| --- | --- |
| Acceptance (1 MiB default) | Sender and receiver counts equal and at least the target; both streams carry data |
| Larger `--transfer-bytes` | `target ≤ received ≤ sent ≤ target + 2 × 16 KiB`; only received bytes count toward a rate |

The 1 MiB cases request 16 KiB host socket queues (`-w 16K`). With unbounded queues one stream could finish the entire budget before its sibling carried any data. Pacing with `-b 10M` is not used: iperf then overshoots its reverse byte target until its reporting tick and fails exact accounting. Timed runs (`-t`) are not used either, because a timed stop can end receiver accounting with bytes still buffered and exercises the adapters' abrupt-close handling, which these demonstration adapters do not make robust: after a timed stop the Rust adapter exits on a backend `ConnectionReset` and Swift's next transfer times out. Arbitrary application aborts are not validated; robust per-connection error isolation and cancellation belong to the application adapters, which should use those diagnostics.

### Link conditions

`--delay-ms` (one way), `--rate-mbps` (aggregate per direction), `--queue-packets` and `--drop-every` insert `scripts/tcp_packet_link.py` between the TUN and the stack inside the private namespace. It serializes packets at the configured rate, tail-drops when its finite queue (which also holds packets waiting out the delay) is full, and drops every Nth payload packet in each direction. `--trace` records TCP flags, sequence, ACK, window, length and observation, delivery and drop timestamps. The ordinal drop rule gives both implementations the same link policy, not an identical loss sequence, because their packetization differs. Forward iperf mostly measures the Linux sender against the userspace receiver; reverse exercises the userspace CUBIC sender.

`scripts/benchmarks/benchmark-tcp-applications.py` records its plan, then runs one Swift and one Rust capture per condition:

| Condition | iperf byte target | Link |
| --- | ---: | --- |
| Local | 128 MiB (256 MiB with `--local-transfer-bytes 268435456`) | No delay, rate limit or loss |
| RTT 20 ms | 8 MiB | 10 ms each direction |
| Congested | 2 MiB | 10 ms each direction, 5 Mbit/s, 16-packet queue, every 97th payload packet dropped |

Rates include the Python bridge, kernel TCP, adapters and servers. They are not isolated controller benchmarks or Internet predictions.

## The Rust comparison adapter

`scripts/references/build-reference.py tcp-applications` builds `Validation/Interop/RustTCPApplications/main.rs` from the pinned tailscale-rs (v0.7.1) with its exact lockfile and smoltcp 0.14.0. That revision selects no congestion controller (N7), so compare its throughput with Swift's CUBIC only with the revision named. It uses the real `ts_netstack_smoltcp` command-channel wrapper and async runner, following its `tcp_listen_tun_async` example, with the same addresses, ports, buffers, MTU, forwarder concurrency, servers and commands. Swift targets never build or link it.

- It enables native `std`, `tokio` and `smoltcp/std`; unlike the native-std netstack reference it does not add `socket-tcp-cubic`.
- Its wire device advertises normal software checksums instead of the in-memory pipe's offload capability, because Linux validates them. Checksum computation and TCP behavior stay upstream.
- The wrapper's `AsyncWrite::shutdown` is a no-op, so the adapter keeps a stream until the backend finishes its response and then lets `Drop` close it. Swift uses `finishSending()`.
- Like Swift, it uses persistent bounded accept workers. Selecting between a fresh channel-based `accept()` future and completed handlers cancelled the pending accept and timed out the second request.

The original crate's TUN examples are demonstrations, not an assertion suite; these checks add assertions around their stream and listener contract. No dependency-owned test suite is run.

## Persistent TCP over the encrypted topology

`scripts/interop/live.py run connectivity --application tcp` runs `Tests/DataplaneTests/ConnectivityTCPApplications.swift` against `Validation/Interop/GoConnectivity/tcp.go`. Go uses the unchanged gVisor TCP stack selected by Tailscale v1.104.1 with its WireGuard, Disco, STUN and DERP code; Swift composes its production `Netstack`, dataplane, discovery, monitor and transport components.

One IPv4 and one IPv6 stream stay open for the whole scenario. Each exchange carries a deterministic 32,768-byte frame, larger than the Swift rings; Go validates the sequence and every byte before echoing, and Swift compares every returned byte regardless of segment boundaries. After the last exchange Swift half-closes and expects Go's `done` marker and EOF.

The topologies are routed IPv4, routed IPv6, kernel NAT and forced DERP, with direct-path loss and recovery and live address replacement. The streams survive every transition. During loss the next frame is sent *before* the route expires, so the kernel drops in-flight data and TCP must retransmit once discovery selects DERP. TCP may repeat ACKs and segments, so duplicate-packet rejection applies only to the raw and UDP modes; full-frame comparison and Go's sequence ledger prove exactly-once delivery. The stable DERP/control address stays up while the direct address changes, so this does not prove reconnecting every underlay connection at once, arbitrary NAT traversal or hosted-tailnet acceptance.

## Validation

```sh
python3 scripts/references/build-reference.py tcp-applications
python3 scripts/interop/interop-netstack-device.py --applications --binary PROFILE_EXECUTABLE --output OUTPUT --iperf IPERF3
python3 scripts/interop/interop-netstack-device.py --applications --label rust --binary RUST_REFERENCE --output OUTPUT --iperf IPERF3
python3 scripts/interop/live.py run connectivity --application tcp --profile PROFILE --skip-build
python3 scripts/benchmarks/benchmark-tcp-applications.py --swift SWIFT_RELEASE --rust RUST_RELEASE --output NEW_DIRECTORY
python3 scripts/benchmarks/summarize-tcp-applications.py CAPTURE_DIRECTORIES --output SUMMARY_JSON
```

Run each command alone. The harness defaults to an iperf3 unpacked under `.build/netstack-11-8/tools/root`: run `apt-get download iperf3 libiperf0 libsctp1` in `.build/netstack-11-8/tools`, then `dpkg-deb -x ARCHIVE root` for each archive; no system service is installed. The Linux arm64 records use Ubuntu iperf3/libiperf0 `3.16-1build2` and libsctp1 `1.0.19+dfsg-2build1`. `--iperf` selects another iperf3. curl is the host's executable; exact tool versions and hashes are kept with each result. For CPU attribution, wrap an executable with `perf stat -e task-clock,context-switches,cpu-migrations perf record -e cpu-clock -F 199 --call-graph fp -- EXECUTABLE "$@"` and pass the wrapper to the harness; never substitute profiled rates for unprofiled comparisons.
