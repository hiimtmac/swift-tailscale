# Development tooling

Everything here is development-only: no Swift target builds or links it. Rust and Go references run as separate processes at pinned versions.

Run commands from the package root. Run one build, test, sanitizer or benchmark at a time. Builds use each tool's default parallelism; set `SWIFT_TAILSCALE_JOBS=N` (or `make JOBS=N`) to limit the `swift`, `cargo` and `go build` jobs every runner starts (`build_jobs.py`).

## Front door: `make`

`make help` lists every long-lived target. Each one calls a single tool below.

| Target | What it runs |
| --- | --- |
| `make build`, `make test` | `validation-swift.py` across core and the native adapters (`FILTER=…`, `ARGS=…`) |
| `make test-release`, `make test-asan`, `make test-tsan` | Release, AddressSanitizer and the instrumentation-checked ThreadSanitizer runner (`test-tsan.py`) |
| `make lint`, `make format` | Strict swift-format over every tracked Swift tree |
| `make docs`, `make docs-contributor`, `make doc-links` | DocC archives (`docs.py`) and the Markdown link checker |
| `make checks` | Ownership/lifetime probes (`checks/check-ownership.py --all`), the IR/erasure checks and the reference coverage maps |
| `make dependencies`, `make tooling-packages` | Reviewed pins, ranges, package copies and imports; the interop package boundaries |
| `make tooling-test` | Every offline test of this tooling (`tests/`, `four_way/test_*`) |
| `make fuzz-replay` | Saved fuzz inputs under ASan |
| `make bench SUITE=… CANDIDATE=…`, `make bench-list`, `make bench-guard BASELINE=… CANDIDATE=…` | Matched Swift/Rust component benchmarks (`benchmarks/bench.py`) |
| `make reference`, `make go-toolchain` | The pinned tailscale-rs checkout and Go validation compiler |
| `make fixtures`, `make reference-check` | Reference fixture reproduction (`references/fixtures.py`); everything to rerun after a reference pin update |
| `make interop-list`, `make interop SCENARIO=… ARGS=…` | One live interoperability scenario (`interop/live.py`); an adapter's own `make interop` adds its `scripts/interop_*.py` scenarios through `SWIFT_TAILSCALE_INTEROP_SCENARIOS` |
| `make docker TARGET='…'` | Any of these targets inside the official Swift image, with only Docker on the host (`container.py`; [CI guide](../docs/CI.md#without-installing-toolchains-make-docker)) |
| `make build-android`, `make test-android`, `make wasm-sdk`, `make test-wasm-filter` | Android cross-build and adb test run (`android.py`), the pinned Wasm SDK and the ordinary-Wasm filter check |
| `make ci` | The full local correctness gate, in order, stopping at the first failure |

Probes, reproducers and one-off diagnostics have no make target; run them directly. Untracked personal targets may live in `local.mk`.

## Layout

| Directory | Contents | Main entry point |
| --- | --- | --- |
| `benchmarks/` | Component suites, four-way and application measurements, profiling | `bench.py` (suites in `suites.py`, capture checks in `checks.py`) |
| `checks/` | Policy checks (pins, imports, packages, links), compiler probes, reproducers | `check-ownership.py` (probes in `ownership/AREA/`) |
| `ownership/` | Ownership/lifetime probe sources; `// expect-error: REGEX` marks a probe that must be rejected | — |
| `references/` | Pinned Rust/Go reference builds, fixture families, upstream test mapping, evidence probes | `fixtures.py`, `build-reference.py`, `rust-probes.py`, `reference-check.sh` |
| `interop/` | Live interoperability scenarios (Go peers, Headscale, network namespaces) | `live.py` (scenarios in `scenarios_*.py`, shared helpers in `harness.py`) |
| `four_way/` | The public four-API transfer harness behind `benchmarks/benchmark-four-way.py` | — |
| `tests/` | Offline tests of this tooling | `make tooling-test` |
| `embedded/`, `keys/`, `runtime/`, `serialization/`, `platform/` | Probe sources and platform drivers used by the checks above | — |

Shared Python modules sit directly in `scripts/` and are imported normally: `validation_cache.py`, `rust_reference.py`, `go_toolchain.py`, `gvisor_reference.py`, `swift_fixture_resource.py`, `tailnet_fixture.py`, `proxy_fixture.py`, `process_observation.py`, `packet_bytes.py`, `tcp_applications.py`, `tcp_packet_link.py` and `tcp_bridge_capture.py`. To add a case, add a row or function to the existing table instead of a new script: a suite to `benchmarks/suites.py`, a fixture family to `references/fixtures.py`, a probe file to `ownership/AREA/`, a standalone Rust consumer to `references/build-reference.py`, an evidence probe to `references/rust-probes.py`.

Live interoperability runs through `interop/live.py`: each scenario starts its pinned Go, Headscale or derper peers and runs the core's `@testable` Swift live tests under the selected `--profile` (debug, release, ASan, TSan). Three files stay beside it: `build-interop.sh` (the separate interop package), `interop-control-map.sh` (the Headscale fixture, hashed into four-way provenance) and `interop-netstack-device.py` (TCP-application provenance hashes it). The [Tailcat pipe example](https://github.com/hiimtmac/swift-tailscale-examples/blob/main/tailcat/README.md) documents interoperability with the Go executable.

Every package shares `package.mk` (build, test, sanitizers, lint), `android.mk` and `wasm.mk`; each package's `.github/workflows/ci.yml` runs only these make targets after `.github/actions/setup`, so `make TARGET` reproduces any CI job ([CI guide](../docs/CI.md)).

## Choosing checks

| Work | Run |
| --- | --- |
| Iteration | `make test FILTER=…`, `make lint` |
| Code change | `make build`, full `make test`, `make lint`, then the release, sanitizer, ownership or interop checks for the areas you changed |
| Broad or release acceptance | `make ci`, plus the package, live and native-platform checks the change needs |
| Performance | Swift before/after on a representative workload, then `make bench` for the affected suite ([measuring a change](../docs/PERFORMANCE.md#measuring-a-change)) |
| Reference pin update | `make reference-check` |
| Documentation only | Diff and `make doc-links` |

Select the checks the change affects; `make ci` deliberately runs everything. Filters limit execution, not compilation: `make test-release FILTER=DataplaneTests`, `make test-asan FILTER=…`, `make test-tsan FILTER=…`. Routine sanitizer, fuzz and interop runs permit the official SwiftSyntax host prebuilts; pass `--disable-experimental-prebuilts` to `validation-swift.py` or `test-tsan.py` for a host-tool investigation ([SwiftSyntax prebuilts](../Sources/JSONSupport/JSONSupport.docc/SerializationDependency.md#swiftsyntax-prebuilts)). `test-tsan.py --fully-instrumented` rechecks the original compiler failure behind the runner's narrow TSan exception, with source dependencies in its own cache; `tsan-swiftc.py` is the narrow wrapper.

## Specialised entry points

| Need | Command | Notes |
| --- | --- | --- |
| Incremental core build/test | `scripts/validation-swift.py build`; `… test` | Release and ASan too, with per-toolchain caches. The monorepo's root `make` targets run each adapter's own targets on the same caches. |
| DocC archives | `scripts/docs.py consumer \| contributor` | `--package-path`, `--target`, `--print-targets`, `--wasi` |
| swift-serialization regressions | `scripts/checks/check-serialization.sh debug\|release\|asan\|tsan [--regressions-only]`; `scripts/checks/check-serialization-overflow.py debug\|release\|asan` | Project-owned definitions against the unchanged external product; the 16 original overflow controls with two-second deadlines. `prepare-new-codable-validation.py [--diagnostics]` prepares both. |
| Dependencies | `checks/check-dependency-ranges.py [--latest \| --minimum-lockfile PATH]`, `check-package-copies.py [--write]`, `check-foundation-imports.py` | `make dependencies` runs all three; `check-serialization-upstream.py` reports, over the network, upstream changes past the pinned release |
| NaCl optimized code | `scripts/checks/check-nacl-codegen.sh` | Scratch-clearing stores and optimized IR/assembly ([NaCl boxes](../Sources/CryptoPrimitives/CryptoPrimitives.docc/NaClBoxes.md#timing-and-cleanup-boundaries)) |
| Ordinary and JavaScript-hosted Wasm | `scripts/checks/check-wasm-filter.sh` (`make test-wasm-filter`); the JavaScript-hosted networking probe is `make test-wasm-networking` in `swift-tailscale-browser` | Official Swift Wasm SDK (`make wasm-sdk` installs it) |
| iOS Simulator (macOS, Xcode) | `scripts/platform/apple-simulator-validation.py` (`make test-ios-simulator`) | Runs the `Validation/AppleSimulator` probe app's URLSession and managed-proxy matrix in a dedicated Simulator against a local Headscale, relay and Go peer, over direct and relay paths; the fixture CA is trusted only on that device |
| Interop executables | `scripts/interop/build-interop.sh PRODUCT`; `checks/check-tooling-packages.py` | The separate `Validation/Interop` package |
| Fuzzing | `scripts/fuzz-wire.sh --replay \| --time 60` | [Fuzzing guide](../Validation/Fuzzing/README.md) |
| Four-way and application paths | `benchmarks/benchmark-four-way.py`, `four-way-ab.py`, `profile-four-way.py`, `summarize-profile.py` (the adapters' application paths run from the monorepo's root `scripts/benchmark-application-paths.py`) | [Four-way runner](../Benchmarks/FourWay/README.md), [profiling](../docs/PROFILING.md#repository-scripts) |
| Tailcat and TCP applications | `benchmarks/benchmark-tailcat.py`; `benchmark-tcp-applications.py`, `summarize-tcp-applications.py` | [TCP applications](../Sources/Netstack/Netstack.docc/ApplicationValidation.md) |
| Saved capture medians | `benchmarks/summarize-benchmarks.py RESULTS_JSON` | Clamped HDR medians without rerunning |
| Reference builds | `references/build-reference.py TARGET [--historical]`; `build-netstack-reference.py --native-std [--preaccept-eof \| --last-ack-window]`; `build-ssh-reference.py` | Pinned, offline, serial Rust consumers |
| Upstream coverage | `references/inventory-upstream.py`, `map-upstream-tests.py --check`, `checks/check-store-coverage.py` | Map the reference's tests onto ported Swift tests |
| Pinned Go compiler | `scripts/go_toolchain.py --install` | `.build/tailscale-go`; `SWIFT_TAILSCALE_GO` overrides |
| Recovery reference build | `four_way/build.py --reference-profile recovery go swift-tailscale rust kit` | Content-pinned gVisor sender repair ([reference profiles](../Benchmarks/FourWay/README.md#reference-profiles-and-network-diagnostics)) |
| Live interoperability | `interop/live.py list`; `interop/live.py run SCENARIO [--profile …] [--dry-run]` | Go DERP, STUN, Disco, Tailcat, Control/Headscale, core API, exit nodes, SSH, WireGuard, host networks; `list` prints each scenario's prerequisites |

## Maintainer checks

These reproduce specific compiler, runtime or reference findings and are run by hand until the finding they track is resolved: `checks/check-gvisor-recovery.py`, `checks/check-wire-inlining.sh` and the `runtime/*Probe.swift` probes. [Known issues](../docs/KNOWN-ISSUES.md) describes the open toolchain findings and names their probes.
