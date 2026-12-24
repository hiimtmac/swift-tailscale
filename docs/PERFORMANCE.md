# Performance

This page summarizes how swift-tailscale performs, the design choices behind it, where its known costs are, and how to measure a change. The results come from one Linux arm64 development VM (four Neoverse-V2 CPUs) and describe that fixture.

## Throughput

The [four-way benchmark](../Benchmarks/FourWay/README.md) runs a TCP transfer application through the public API as a separate optimized process. It transfers to a fixed Go `tsnet` peer through a disposable Headscale tailnet over three paths: direct, through a NAT, and forced through a local DERP relay. Each sample moves 4 MiB per connection after a 256 KiB warm-up, in 16 KiB application writes, and the receiver verifies every byte. The node gets two CPUs; the peer and relay get the other two.

Measured on 2026-12-23 with Swift 6.4.4 against a Tailscale v1.106.3 peer. Median MiB/s over four samples:

| Path | Send, 1 / 8 connections | Receive, 1 / 8 connections |
| --- | ---: | ---: |
| Direct | 299 / 371 | 292 / 436 |
| Through a NAT | 288 / 390 | 280 / 408 |
| DERP relay | 44 / 47 | 58 / 28 |

A 4 MiB transfer lasts only 13–36 ms on a direct path, so one scheduling delay moves a single-connection sample by 10% or more. Over 512 MiB per sample, single-connection direct send runs at 385 MiB/s (median of six; 380–391). Relay throughput varies widely between samples, and single slow samples are common.

## Connections

The same benchmark's connection workloads open a TCP connection, deliver 64 bytes and close it. Each batch runs on an established WireGuard session, after the node is ready and the path has settled. Median completed connections per second, direct path, four samples:

| Role | 1 connection | 8 concurrent connections |
| --- | ---: | ---: |
| Opening (client) | 1,023 | 3,732 |
| Accepting (server) | 563 | 2,127 |

An open takes about 0.7 ms and an accept about 1.6 ms. Through a NAT the rates are within 15% of these; through the relay, opening runs at 887 / 2,354 and accepting at 500 / 1,380. The first connection after startup also completes the WireGuard handshake and takes about 2.5 ms to open or 3.5–3.6 ms to accept on a direct or NAT path.

## CPU, memory and startup

Same capture, direct path:

| Measure | Value |
| --- | ---: |
| CPU-seconds per MiB, 8 connections (send / receive) | 0.0034 / 0.0031 |
| Idle resident memory | 30 MiB |
| Peak resident memory, 8 connections | 40–47 MiB |
| Node startup to ready | 1.2–1.9 s |

Resident memory is sampled from `/proc`. CPU is the node process's user and system time over the payload interval. Single-connection CPU is left out because a 4 MiB transfer uses only one or two ticks of the process CPU clock.

## Design choices behind the numbers

The largest gains came from removing per-packet and per-wait overhead on the data path:

- one timer for the userspace network stack instead of a task per wait;
- a transmit ring that grows on demand to 1 MiB, and a 512 KiB receive window toward peers on a direct path, instead of fixed 64 KiB buffers;
- no per-packet copies in relay bookkeeping;
- no per-packet scratch allocation in ChaCha20-Poly1305;
- batched UDP reads and writes, with segmentation and receive offload where the kernel supports them.

Together these took single-connection direct throughput from about 42 MiB/s (send) and 31 MiB/s (receive) to more than 260 MiB/s.

Some settings were measured and kept on purpose:

- **Nagle's algorithm stays on by default.** Turning it off by default cost 8.7% of relay send throughput. Applications that need it call `TCPStream.setNoDelay(_:)`.
- **CUBIC congestion control** is the default.
- **Relayed peers keep a 64 KiB receive window.** Larger windows let a sender's bursts overflow the DERP server's 32-packet queue per client.

[Considered alternatives](CONSIDERED-ALTERNATIVES.md) lists rejected designs with their measurements, including larger static rings, a 1 MiB direct receive window, and lock and queue alternatives on the packet path. Read it before proposing a performance change.

## Known costs

- **Accepting connections.** An accept takes about 0.9 ms longer than an open. Each packet of the handshake crosses from SwiftNIO's event-loop thread to the Swift concurrency threads that run the tunnel and the userspace stack, and the stack's reply crosses back by waking the event loop; an accepted connection has two inbound handshake packets to an opened connection's one. Running that path on the event loop itself needs SwiftNIO event loops to act as task executors, which SwiftNIO does not yet offer. Servers that handle many short requests should keep connections open where their protocol allows it. Bulk throughput is unaffected once a connection is established.
- **The first connection to an idle peer.** The node probes direct paths only for peers with recent outgoing traffic, so the first packets to an idle peer travel through DERP and the open costs about one relay round trip.
- **Relay throughput** depends on the DERP server and varies from sample to sample.

## Limits of these results

- These are short transfers between processes on one machine. They do not measure WAN latency, packet loss on real networks or energy use.
- Linux arm64 only. Apple platforms have been profiled in a macOS virtual machine and the Simulators; there are no device or energy measurements.
- The results depend on the compiler, the machine and the peer's version. Re-measure on your own hardware before relying on a number.

## Measuring a change

Performance changes need before/after measurements on a representative workload. The component benchmarks live in the separate [`Benchmarks`](../Benchmarks/README.md) package, so the library never resolves the benchmark framework. Each suite times a module's hot operations beside the same operation in the pinned tailscale-rs reference:

```sh
make bench-list                                    # matched Swift/Rust component suites
make bench SUITE=wire-performance CANDIDATE=after  # run one suite and save a capture
make bench-guard BASELINE=before CANDIDATE=after   # compare against a saved baseline
```

Capture the baseline from the code before your change on the same machine, run one benchmark at a time on an otherwise idle host, and never overwrite a baseline to make a candidate pass. Saved baselines are specific to the machine that recorded them, which is why benchmarks do not run in CI. [Profiling](PROFILING.md) explains how to find where time goes. End-to-end changes are measured with the [four-way benchmark](../Benchmarks/FourWay/README.md).
