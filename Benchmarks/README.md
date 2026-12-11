# Benchmarks

This separate development package measures the library's components against the matched Rust reference. It exists so the root package never declares the benchmark framework, and applications never resolve it. [Performance](../docs/PERFORMANCE.md) shows current results and when a change needs measuring; [profiling](../docs/PROFILING.md) shows how to find where time goes with perf and swift-profile-recorder.

There are two kinds of measurement, and they answer different questions:

- **Component suites** (this package): one Swift module's hot operations, such as packet parsing, a handshake or a filter lookup, each beside the same operation in the Rust reference.
- **Public application measurements**: the [four-way runner](FourWay/README.md) transfers data through the public swift-tailscale, Go tsnet, tailscale-rs and TailscaleKit APIs in separate processes.

## Running a suite

One runner, [`scripts/benchmarks/bench.py`](../scripts/benchmarks/bench.py) (or `make bench`), drives every component suite. Each suite in [`suites.py`](../scripts/benchmarks/suites.py) builds the Rust reference and the `Benchmarks` executable, selects its workloads, loads the allocation interposer, measures the matched Rust reference, checks the capture ([`checks.py`](../scripts/benchmarks/checks.py)) and compares it with saved baselines.

Run from the package root, one benchmark at a time on an otherwise idle host:

```sh
make bench-list                                         # suites; [--all] marks those that can time every workload
make bench SUITE=wire-performance CANDIDATE=NEW_CAPTURE ARGS='--guard PREVIOUS_CAPTURE'
# or: python3 scripts/benchmarks/bench.py run wire-performance NEW_CAPTURE --guard PREVIOUS_CAPTURE
```

The example runs the Wire comparison, the suite's own guards and one extra guard. Replace the suite with the affected family below. `--dry-run` prints a suite's exact commands without running them, and `--all` times every Swift workload for suites marked `[--all]`. Every guard runs before the run reports failure. Each run needs a new capture name; never overwrite a baseline to make a candidate pass.

Rust builds use locked dependencies and the pinned reference checkout (`make reference`). Rust and Go tools run as separate processes from the Swift products.

Measure the changed code and its consumers. A filter limits which workloads run, not necessarily what compiles. Check that the expected workload names appear with nonempty samples: an empty selection is not a pass.

## Suites

Suite names are `bench.py run` arguments.

| Workload family | Suites | Design notes |
| --- | --- | --- |
| Harness controls and standalone Rust kernels | `bench.py guard`, [Rust harness](RustReference/Cargo.toml) | `placeholder.integerSum` checks measurement plumbing, not network performance |
| Bits, Array256 and collection operations | Registered in the root executable | |
| Key storage and text encodings | Registered in the root executable | [Key ownership](../Sources/Keys/Keys.docc/KeyOwnership.md) |
| Hex formatting | `hexdump` | |
| Hashes, AEAD and Noise | `crypto` | |
| Native NaCl components | `nacl-components` | Diagnostic kernels; DERP and Disco suites measure their consumers |
| IPv4, IPv6, UDP/TCP, ICMP | `wire-performance`; narrower `ipv4`, `ipv6`, `transport`, `transport-diagnostics`, `icmp` | |
| Checksums, builders, packet storage and TCP options | `checksum`, `packet-builders`, `packet-buffer`, `tcp-options` | [Packet views and builders](../Sources/Wire/Wire.docc/PacketViewsAndBuilders.md), [packet buffers](../Sources/TunnelIO/TunnelIO.docc/PacketBuffers.md) |
| BART, filter and routing | `bart-bitmaps`, `bart-table`, `filter`, `routing-filter`, `routing` | [Filter evaluation](../Sources/PacketFilter/PacketFilter.docc/PacketFilterEvaluation.md), [routing](../Sources/Dataplane/Dataplane.docc/OverlayRouting.md) |
| Runtime and Store | `runtime`, `store` | [Store](../Sources/Store/Store.docc/Store.md) |
| WireGuard messages, handshakes, transport, timers and endpoints | `messages`, `tunnel-handshake`, `tunnel-transport`, `tunnel-timers`, `tunnel-endpoint` | |
| DERP, native JSON and Control | `derp`, `derp-handshake`, `derp-packets`, `new-codable`, `control-noise`, `control` | [JSON integration](../Sources/JSONSupport/JSONSupport.docc/SerializationDependency.md) |
| Dataplane, peers, Disco and STUN | `dataplane`, `peer`, `disco`, `disco-controls`, `disco-crypto`, `stun` | [Packet processing](../Sources/Dataplane/Dataplane.docc/PacketProcessing.md) |
| UDP recovery | `udp-recovery` | |
| Netstack and public buffer conversion | `netstack`, `core-api-buffers` | [TCP protocol](../Sources/Netstack/Netstack.docc/TCPProtocol.md) |
| TCP applications | `scripts/benchmarks/benchmark-tcp-applications.py --help` | [Complete transfers, link models and accounting](../Sources/Netstack/Netstack.docc/TCPCongestionControl.md) |
| Four public APIs | `scripts/benchmarks/benchmark-four-way.py --help` | [Four-way runner](FourWay/README.md) |

## Reading results and guards

Captures live in `.benchmarkBaselines/TailscaleBenchmarks/NAME/`, which Git does not track. Keep raw histograms, commands and source/toolchain metadata alongside any report.

`scripts/benchmarks/summarize-benchmarks.py RESULTS_JSON` prints a saved capture's histogram medians without rerunning it. Workload units come from the harness: a batch is not automatically one packet. Allocation calls and total allocated bytes are a different quantity from resident process memory. Rust allocation results depend on the runner's instrumentation and its positive controls; timing output alone proves no allocation count.

The unchanged guard allows at most **5% slower** and **no added measured allocations** against the relevant baseline; suites add their own checks, such as the Rust reference's checksums and allocation positive controls. `make bench-guard BASELINE=… CANDIDATE=…` (or `bench.py guard BASELINE CANDIDATE [--filter REGEX]`) runs `BenchmarkTool` directly, accepts its improvement-only exit code 4 and fails on regressions.

Baselines are local to the machine that recorded them, which is why benchmarks do not run in CI. A guard whose baseline is absent is reported as unavailable and fails; it never passes. Capture the baseline from the code before your change on the same machine. A new machine, compiler or measurement-tool version needs fresh, clearly labelled baselines: do not silently reset an existing baseline or relabel old results. A failed capture is still a result worth keeping.

## How the package is built

`Benchmarks/Package.swift` is a checked copy of the root `Package.swift` plus the `Benchmarks` executable and the measurement framework. Its `Sources` and `Tests` symlinks compile the root modules, and it enables no adapter traits. After changing the root manifest, run `python3 scripts/checks/check-package-copies.py --write`.

Production libraries and tests keep standard settings; only the benchmark executable gets extra release optimization (whole-module and cross-module optimization), so a microbenchmark can be compiled differently from the shipped library. There is no support product, trait or benchmark SPI. `scripts/benchmark-swift.py` builds with `--package-path Benchmarks --force-resolved-versions`, so the pinned `Benchmarks/Package.resolved` selects every measurement dependency; `bench.py` uses it automatically.

The product and target are `Benchmarks`. The runner creates a generated `TailscaleBenchmarks -> Benchmarks` alias because BenchmarkTool derives a capture's identity from the executable name, and existing baselines are recorded under `TailscaleBenchmarks`. Use `bench.py` for comparable captures: running the binary directly under its own name creates a different result identity.

## Adding or inspecting workloads

Add benchmarks under `Benchmarks/Benchmarks` and register them in `Runner.swift`. To add a component suite, add one function to `scripts/benchmarks/suites.py`.

To check that the executable builds, without measuring anything:

```sh
python3 scripts/benchmark-swift.py build -c release --product Benchmarks
```

[Development tooling](../scripts/README.md) lists the ownership, sanitizer, Embedded and interoperability checks.
