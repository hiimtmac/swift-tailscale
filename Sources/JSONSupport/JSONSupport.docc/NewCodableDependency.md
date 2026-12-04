# The New Codable dependency

Use one exactly pinned build of New Codable for every JSON consumer, and keep its fixed defects, open issues and toolchain exceptions visible.

## Overview

New Codable is the experimental JSON coding library on swift-foundation's `experimental/new-codable` branch. It decodes through visitors and borrowed `UTF8Span` values instead of building a value tree, which is why native DERP and Control decoding use it instead of Foundation's `JSONDecoder`. The project uses the `NewCodable` product from [`hiimtmac/swift-new-codable`](https://github.com/hiimtmac/swift-new-codable) 0.1.0 (`a691aa9d0d88a37ab5ed56abfb1a5e241c652de4`): Apple's branch at `dbe73db`, filtered to New Codable's sources, tests and licenses, plus the two fixed defects below and a project-owned packaging manifest. Production, tests, sanitizers and benchmarks all use this backend: there is no JSON switch and no Foundation fallback for sanitizer runs.

Consumers such as `Control` and `DERP` decode through it directly; the Go-specific rules they share live in this target, described in <doc:GoJSONPolicy>.

## Package boundary and external dependency

- SwiftPM does not let a package that is required by version depend on a branch or revision, so the earlier `hiimtmac/swift-foundation` revision pin made every product consumable only by branch or revision. swift-new-codable publishes version tags instead. The root requires it with `.upToNextMinor(from: "0.1.0")`, and the lockfile pins the reviewed release.
- The package's `upstream` branch is Apple's branch filtered by its `scripts/sync.sh`; `main` merges it and adds the packaging manifest and fixes. Its manually run Sync workflow merges new upstream commits, runs the upstream test suites and tags a release only when they pass. `UPSTREAM.md` in each release records the Apple commit.
- The core watches only swift-new-codable; following Apple's branch is that package's job. `scripts/checks/check-new-codable-upstream.py` reports newer release tags than the pin and unreleased changes on the package's `main`, without advancing the pin. `upstream.base` in `Validation/References/Dependencies/new-codable.json` records the Apple commit the pinned release contains.
- The provider requires Collections `from: "1.7.0"` and SwiftSyntax `603.0.2..<605.0.0`. The lockfiles and `Validation/References/Dependencies/new-codable.json` fix the reviewed transitive commits, and `scripts/checks/check-new-codable-dependency.py` verifies the manifest, lockfiles, provider and unchanged resolved sources.
- Native lockfiles resolve SwiftSyntax 604.0.0. Browser-enabled consumers resolve 603.0.2 to satisfy JavaScriptKit 0.63.0. Under the earlier fork, the move from `e7569509` to `8f55c826` changed only the provider's manifest for that purpose, and the move to `bfe2ad4` rebased the same three commits onto Apple's `dbe73db`, adding upstream's escaped-key coding-path decoding, which no longer force-unwraps the key's UTF-8 conversion, and two macro changes that affect no project type. swift-new-codable 0.1.0 contains exactly that source.
- Dependency sources are never vendored, patched or reformatted. The package's manifest is project-owned: it keeps Apple's target settings except that the two macro targets build in Swift 6 mode. Apple's in-repository Foundation integration, which upstream tests use, is generated into a test-only `NewCodableFoundation` target that is not part of the product. New Codable's existing unsafe internals are permitted only as unchanged upstream source; the exception never extends to project code, which keeps Swift 6, complete concurrency checking, strict memory safety and `Lifetimes`.
- The package depends only on swift-collections and swift-syntax, both by version. The earlier provider's unused `swift-foundation-icu` `main` requirement is gone from every lockfile. The browser example carries its own provider pins.
- Benchmarks live in the root benchmark package; interop and fuzzing use their own local packages.

## Fixed provider defects

Fork revision `e7569509` fixed two defects found while integrating. Both fixes are carried by swift-new-codable 0.1.0 as commit `e22fbaa`, unchanged.

**Unicode-escape diagnostic trap.** Six bytes, `22 5c 75 c3 a9 22`, are valid UTF-8 for `"\ué"`, a malformed `\u` escape. The parser consumed the first non-hex byte, `c3`, built its error message from that incomplete UTF-8 sequence, and force-unwrapped a failed `String` conversion, trapping instead of returning a syntax error. `22 5c 75 ff 22` trapped the same way. The fix reports an explicit invalid-UTF-8 diagnostic and returns a decoding error; valid strings and ASCII diagnostics are unchanged. A whole-document UTF-8 check would not have prevented the first case. The defect was found by the wire fuzzer through Control's raw JSON path: the fixed 180-second campaign that closed the NaCl backend replacement failed with exit 77 on reviewed provider `2c6f5627`. The failing path contained no NaCl operation, and the finding does not establish network exploitability.

**Integer-overflow recovery loop.** After an integer overflowed, the recovery loop used `break` inside a `switch` on reaching a delimiter. In Swift that exits only the `switch`, so the loop never terminated. Returning at the delimiter fixes termination and leaves the punctuation for the caller; if a later exponent makes the number representable, the parser rewinds before retrying floating-point conversion. Neither repair adds Go-specific number syntax to the general parser; those rules stay in <doc:GoJSONPolicy#Integers>.

Retained coverage, which future updates must keep:

- the original 1,022-byte crashing input and both minimal reproducers in `Validation/Fuzzing/Crashes/WireViews/`, replayed by `scripts/fuzz-wire.sh --replay`;
- the focused fork suites for both defects, linked with the five retained project regressions by `scripts/checks/check-new-codable.sh MODE --regressions-only`;
- the 16 original overflow controls, each run in a child process with a two-second deadline by `scripts/checks/check-new-codable-overflow.py MODE`. A timeout is a failure.

```sh
scripts/fuzz-wire.sh --reproduce Validation/Fuzzing/Crashes/WireViews/new-codable-unicode-escape-utf8
```

## Updating the provider

1. Review the provider, runtime, macro, test and license changes at an exact candidate commit.
2. Update the manifests, lockfiles, dependency metadata and generated validation templates together.
3. Run the project regressions, the affected consumers and the focused bug reproducers. Routine validation does not run the dependency's own runtime or macro suites.
4. Keep the runtime, generated-code, macro and project instrumentation and object checks, fuzz replay and the independent compiler-workaround checks below. A parser or graph change shared by every consumer can require the full test and sanitizer runs.
5. Compare the real DERP and Control workloads with their allocation controls; JSON microbenchmarks do not establish control-map performance. Report variable allocation counts with the clamped percentile and observed range from `scripts/benchmarks/summarize-benchmarks.py`.
6. Exercise the live boundaries: `scripts/interop/live.py run derp` against a stock Go DERP server, and `scripts/interop/live.py run control-registration` and `scripts/interop/interop-control-map.sh` against Headscale.

## macOS JSON boundary sweep stack overflow

`WireTests.ParserFuzzTests.boundaries()` is disabled on macOS by a conditional Swift Testing trait. Its body still compiles, and it still runs on Linux. The sweep is one deterministic pass over 20,736 base inputs, every length from 0 to 80 with every byte value, including alignment variants and several parser families. The other two `ParserFuzzTests` definitions and the separate fuzz executable stay enabled. A skipped sweep is not a passing check.

On macOS 27.0.1 (26A434) with Apple Swift 6.4.2 (`swiftlang-6.4.2.1.9`), the crash report `swiftpm-testing-helper-2026-10-29-214508.0003.ips` shows `SIGBUS` (`KERN_PROTECTION_FAILURE`) in the stack guard below a 544 KiB cooperative worker stack, with 1,158 frames on the faulting thread. The chain is `ParserFuzzTests.boundaries()` → `ParserFuzz.exercise(_:)` → `ParserFuzz.json(_:)` → `NewJSONDecoder.decode` → recursive array decoding → `JSONParserDecoder.CodingPathNode.pathComponents`, faulting in recursive error-path construction at `JSONParserDecoder.swift:1314/1325` of provider `e7569509`. The decoder's logical 512-level nesting limit does not prevent this stack exhaustion on inputs of at most 80 bytes. The first crashing input has not been isolated. On Linux, the same debug test exits 139 when run with a process-local `ulimit -s 544` and passes with the normal stack; that is more small-stack evidence, not an Apple fix. The conditional trait was validated on Linux, where the sweep still runs and passes; the skip itself has not yet been verified natively on macOS.

**Removal condition.** Review a provider fix for bounded-stack nested decoding and error-path construction, then rerun the unchanged sweep on ordinary macOS worker stacks, including parallel execution, and the full debug suite. Keep the malformed and deeply nested JSON coverage and the pin and integrity rules. The skip changes no production parser or dependency source and does not resolve any other Apple issue.

```sh
scripts/validation-swift.py test --no-parallel --filter 'WireTests.ParserFuzzTests'
```

## Why the TSan exception remains in the build runner

Swift 6.4 and 6.4.1 crash while compiling the BasicContainers dependency with ThreadSanitizer: LLVM rejects invalid bitcasts in `_HTable+Bitmap`. Swift 6.4.2 still fails with the same `Invalid bitcast`, and so does 6.4.1 with Collections 1.7.6 (checked with a one-target package on the `BasicContainers` product built with `--sanitize thread`). SwiftPM has no supported per-target sanitizer override, and settings on project targets do not change how dependencies compile.

`scripts/tsan-swiftc.py` therefore removes `-sanitize=thread` for BasicContainers only, using an isolated build cache and an explicit omission log. BasicContainers still runs, without its own race instrumentation; New Codable, project code and their tests stay instrumented. Do not extend the omission, change the JSON backend or weaken language settings to avoid it. `scripts/test-tsan.py --fully-instrumented` keeps the all-source compiler reproducer. The six Control HTTP-upgrade definitions have a separate continuation-runtime exception, listed in `docs/KNOWN-ISSUES.md`.

**Removal condition.** Remove the wrapper only after a fixed toolchain compiles the reproducer and passes the required instrumented test runs.

```sh
python3 scripts/test-tsan.py --fully-instrumented
```

### Collections preview-trait exception

The Vapor provider fork `hiimtmac/swift-http-api-proposal` enables swift-collections' `UnstableContainersPreview` trait. With that trait, Collections 1.7.5 (`f96b909`) and 1.7.6 (`8875444`) compile a `deinit` in `RigidDeque+Consumption.swift:230` that Swift 6.4.1 rejects under `-sanitize=thread` ("lifetime-dependent variable 'self' escapes its scope"), so no TSan build that includes Vapor completes. A standalone Collections checkout reproduces it on Swift 6.4.1 with Collections 1.7.5 and 1.7.6:

```sh
swift build --target DequeModule --sanitize thread --traits UnstableContainersPreview  # fails
swift build --target DequeModule --sanitize thread                                       # passes
swift build --target DequeModule --traits UnstableContainersPreview                      # passes
```

The defect is in Collections and the compiler, not project code. The project therefore lets `scripts/tsan-swiftc.py` drop `-sanitize=thread` for `DequeModule` only when its compile carries `-DUnstableContainersPreview`, logging the condition. `scripts/test-tsan.py` rejects any other omission and checks objects: `DequeModule` uninstrumented and `ContainersPreview`, the trait's own module, instrumented. `Deque` code that is inlined or specialized into a calling module is compiled with that module's instrumentation; code that remains in `DequeModule`'s own objects runs without race checks. `DequeModule` without the trait keeps full instrumentation.

**Removal condition.** Remove the `DequeModule` case when the reproducer above compiles with a pinned Collections or compiler, then run `python3 scripts/test-tsan.py --package-path ../swift-tailscale-vapor` without it.

## SwiftSyntax prebuilts

New Codable's macros are built with SwiftSyntax. Routine ASan, TSan, fuzz and interop runs may use the matching official SwiftSyntax host prebuilts: those binaries run in the compiler, not in the tested program, so they need not be instrumented. Project code, macro-generated code, the source-built New Codable runtime and the macro implementations keep their instrumentation and object checks.

Eligibility depends on the SwiftSyntax release, compiler and host, and does not establish that an artifact is available or was used; the official manifest has returned 404 for some toolchain and host combinations, in which case host tools build from source. Use an explicit source build for host-tool diagnostics. `scripts/test-tsan.py` accepts explicit prebuilt preferences; its `--fully-instrumented` mode disables prebuilts and rejects an override that enables them. Never relabel an artifact for a different compiler.

## Validation

Run serially, inside the repository's bounded resource scope:

```sh
python3 scripts/checks/check-new-codable-dependency.py
scripts/checks/check-new-codable.sh debug --regressions-only
python3 scripts/checks/check-new-codable-overflow.py debug
scripts/fuzz-wire.sh --replay
```

`check-new-codable.sh` accepts `debug`, `release`, `asan` or `tsan`; the overflow check accepts `debug`, `release` or `asan`. Scope release and sanitizer runs to the affected consumers.
