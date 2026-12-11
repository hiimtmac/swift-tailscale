# Agent and contributor rules

This file is the short form of this repository's rules for coding agents and contributors. The full binding policy is [docs/CODING.md](docs/CODING.md); where the two differ, `CODING.md` wins. Also read [CONTRIBUTING.md](CONTRIBUTING.md).

## Project

swift-tailscale implements a userspace Tailscale node in native Swift, for embedding in applications. It follows a reviewed, pinned [tailscale-rs](https://github.com/tailscale/tailscale-rs) revision; Go Tailscale is the authority on wire behavior. The Rust code is a behavioral reference, not a structure to copy.

- **Scope.** Full tsnet parity, replacing the official client backend, Linux overlay TUN and system VPN integration are out of scope. Do not add features beyond the existing scope without maintainer agreement.
- **No Rust or Go in products.** Production targets and build plugins never build or link Rust or Go. References run as separate development processes at exact reviewed pins (`make reference`, `make go-toolchain`); never float a reference to a newer revision.
- **Reference differences.** Match the pinned reference unless [REFERENCE-DIFFERENCES.md](docs/REFERENCE-DIFFERENCES.md) records a difference. Each difference has an ID, an exact scope, regressions and a removal condition; preserve all of them. A bounded correction never authorizes a broader divergence. Propose a new difference only for a real, demonstrated problem, and get agreement first.
- **Layout.** `Sources/` holds one target per concern (most map to a tailscale-rs crate), `Tests/` the Swift Testing suites, `Benchmarks/` the matched Swift/Rust benchmarks, `Validation/` external-consumer, fuzz and interop packages, `scripts/` the tooling behind the `Makefile`, `docs/` the public design documents. Framework adapters live in separate `swift-tailscale-*` packages that depend on this one.

## Ask before

- adding `unsafe` code, a dependency, or a public API change;
- introducing a new reference difference;
- weakening a language setting, a benchmark guard or baseline, or a test assertion;
- skipping a required check.

## Language settings (never weaken)

- Swift 6 language mode, complete concurrency checking, strict memory safety and the `Lifetimes` experimental feature. Swift 6.4 is the minimum; `.swift-version` is the CI toolchain.
- Never use `@unchecked Sendable`, `nonisolated(unsafe)`, `@preconcurrency`, unsafe lifetime overrides, `unsafeFlags` or diagnostic-silencing flags. Fix the design; if that seems impossible, stop and ask.

## Modern Swift

- Bytes: `Span`/`RawSpan`, `MutableSpan`/`MutableRawSpan`, `OutputSpan`, `RawSpan` safe integer loads, and `withTemporaryAllocation` for scratch space. Not `Unsafe*Pointer`, `Data`, or temporary arrays.
- Storage: `InlineArray<N, T>` for fixed sizes (keys, nonces, bitmaps); `UniqueArray`, `UniqueBox`, `Ref`/`MutableRef` for unique or borrowed ownership.
- Ownership: `~Copyable` with `borrowing`/`consuming` for values that must not be duplicated (keys, sessions, sockets); `~Escapable` with `@_lifetime` for views that must not outlive their source. Custom `~Escapable` types stay internal; public API exposes `Span` or closure-scoped access (`withPacket { view in … }`). Borrowing is a tool, not a blanket rule: small owned values may be simpler and faster.
- Synchronization: `Mutex` and `Atomic`, never `NSLock`, `DispatchQueue` or `os_unfair_lock`.
- Errors: typed throws, `throws(SomeError)`. Untyped `throws` only where a dependency's protocol or closure requires it (NIO handlers, Foundation callbacks, argument-parser `run()`).
- Attributes: `@inline(always)` (only where a benchmark shows it helps) and `@specialized(where …)`, not the underscored forms.
- Apple's floor is 26, but some APIs above ship only in Apple 27 runtimes. Import the internal `Compatibility` module and follow [APPLE-26-COMPATIBILITY.md](docs/APPLE-26-COMPATIBILITY.md); Linux builds cannot detect a missing substitute.

## Concurrency

- Translate tokio, never emulate it: child tasks in task groups instead of `spawn`; `AsyncStream`/`AsyncChannel` instead of channels; task-group races or `merge` instead of `select!`; an actor (or `Mutex` for short synchronous hot sections) instead of `Arc<Mutex<T>>`; native cancellation instead of cancellation tokens.
- No unstructured `Task {}` or `Task.detached` except at a documented top-level entry point. No Dispatch, completion handlers or Combine.
- Every timer, timeout and retry takes an injected `Clock`, so tests run with a manual clock. Public convenience entry points supply `ContinuousClock`.
- Prefer `NIOAsyncChannel` over futures; await futures with `get()` or `getAbandoningOnCancel()`, never `wait()`.

## Unsafe code

Allowed only after profiling shows a hot path that cannot reach its target otherwise, and only with maintainer agreement. Mark every use `unsafe`, state its invariant in a comment and link the justifying benchmark. The few existing exceptions (socket and netlink owners, two Security-framework trust calls, one `rename(2)`, and the Apple `MutableRef` substitute copied from the standard library, the only permitted lifetime override) are listed in `CODING.md` and do not extend to new code.

## Foundation and dependencies

- Import Foundation as `PlatformFoundation` and the C library as `PlatformLibc`; never `Foundation`, `FoundationEssentials`, `Glibc` or `Darwin` directly. `make dependencies` checks the Foundation imports and lists the few exceptions that need full Foundation. Use Foundation only at existing unavoidable boundaries.
- JSON for native DERP and Control uses the exactly pinned swift-serialization provider; do not vendor or patch dependency sources (fixes go to its fork), and do not add a second JSON backend.
- Resolved dependencies stay exactly pinned in `Package.resolved`.

## Performance

- Avoid needless allocation, copying, reference counting and dynamic dispatch in hot paths (parsing, crypto, tunnel, filter, routing, netstack), but weigh measured time, memory and clarity together. Zero allocations is a target, not a rule.
- Prefer generic parameters for pluggable performance-sensitive components (transport, netstack, clock, store); existentials are fine where their semantics and measured cost suit.
- Measure before and after on a representative workload ([PERFORMANCE.md](docs/PERFORMANCE.md#measuring-a-change)). The guards (no time regression over 5% against `main`, no extra allocations) flag tradeoffs for review; never reset a baseline or loosen a threshold to make a change pass. Comment the measured reason wherever performance justifies less idiomatic code.

## API, naming and errors

- Public API is Swift-native: async/await, actors, `AsyncSequence`, typed throws, initializers with defaults, cooperative cancellation. No builder chains or `Result` returns. `~Copyable` in public API only where it prevents real misuse.
- Implementation modules have descriptive names without a `Tailscale` prefix (`Keys`, `Wire`); types inside modules are unprefixed. Qualify an ambiguous name with a module selector, `Module::Name`, never `Module.Name`.
- Prefer instance methods and extensions with a natural receiver, static methods for type-level construction. Free functions need a clear reason.
- Propagate errors to the responsible owner. Tolerated failures use `do`/`catch` with the reason in the catch; keep `try?` when that catch would hold only a comment, and put the reason above it. Preserve the original error through cleanup.
- Logging follows swift-log library practice: never construct `Logger(label:)`; accept `logger: Logger = .current` and read it once for long-lived components. Log at `info` or below.
- `withTaskCancellationShield` only where cleanup must finish despite cancellation.

## Tests

- Swift Testing only (`@Test`, `#expect`, parameterized tests), not XCTest.
- Port the matching reference tests before implementing a reference change, with the same inputs and expected outputs. Keep the Rust test path in the display name (`@Suite("ts_bart::tests")` plus `@Test("insert_overlap")`). Unimplemented features are ported and marked `.disabled("not yet implemented: <feature>")`; tokio-timing tests are rewritten with a manual clock under the same name.
- Fixtures go in `Tests/<Target>Tests/Fixtures/` (large corpora as resource text files, not giant Swift literals), with source provenance and the original notice; add upstream license text to `THIRD-PARTY-NOTICES.md`.

## Source layout

- Every Swift file except manifests, generated sources and DocC examples starts with the `// Copyright (c) Tailscale Inc & AUTHORS` / `// SPDX-License-Identifier: BSD-3-Clause` header. Ported code keeps its original notices.
- Name the upstream counterpart (project, revision, file or symbol) in a ported file. Keep Rust type and file names recognizable; one substantive type per file.
- Multi-parameter declarations put each parameter on its own line; statements in bodies go on their own lines. `swift format` (Apple's, configured by `.swift-format`) owns layout.

## Checks

For every code change:

```sh
make build
make test     # full debug suite; narrow with FILTER=... while iterating, but finish with the full run
make lint     # swift format lint --strict
```

Add the checks that cover the change, including tests of the code that consumes it: `make test-release` for code changes; `make test-asan` (and `make fuzz-replay` for parsers) for memory, buffer, parser and hostile-input code; `make test-tsan` for actors, tasks, locks and shared state; `make checks`, `make dependencies`, `make reference-check` or `make interop SCENARIO=…` when the change can affect them. `make ci` is the full gate. A filter that selects no tests is not a pass; report exactly what ran, and keep failed or contrary results rather than rerunning until green. Documentation-only changes need `make doc-links`.

Changes to this package can break the adapter packages; build and test the affected `swift-tailscale-*` consumers too.

## Documentation

Public documents describe the current design and why it was chosen: no task numbers, dates of approval or work history. Keep DocC articles next to the code they describe, and keep links working from a fresh clone.
