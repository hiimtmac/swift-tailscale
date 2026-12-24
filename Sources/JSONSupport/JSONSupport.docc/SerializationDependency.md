# The swift-serialization dependency

Use one exactly pinned build of swift-serialization for every JSON consumer, and keep its fixed defects, open issues and toolchain exceptions visible.

## Overview

swift-serialization is the Swift project's serialization library, the successor to the experimental New Codable design. It deserializes through visitors and borrowed `UTF8Span` values into single-use, noncopyable deserializers instead of building a value tree, which is why native DERP and Control decoding use it instead of Foundation's `JSONDecoder`. The project uses the `Serialization` and `SerializationJSON` products from [`hiimtmac/swift-serialization`](https://github.com/hiimtmac/swift-serialization), a fork of [`swiftlang/swift-serialization`](https://github.com/swiftlang/swift-serialization) whose releases add an Apple 26 deployment floor and a swift-syntax 603 lower bound to an unchanged upstream base; the three parser fixes the project found (below) are merged upstream. Production, tests, sanitizers and benchmarks all use this backend: there is no JSON switch and no Foundation fallback for sanitizer runs.

Consumers such as `Control` and `DERP` deserialize through it directly; the Go-specific rules they share live in this target, described in <doc:GoJSONPolicy>.

## Package boundary and external dependency

- The root requires the fork with `.upToNextMinor(from: "0.1.8")`, and the lockfile pins the reviewed release. Upstream has published its own 0.1.0 and 0.1.1 since the fork began its 0.1.x series, so the same tag names denote different trees in the two repositories: the fork continues its own numbering (0.1.8 is upstream 0.1.1 plus the fork commits), and a clone that fetches both remotes must not fetch upstream tags.
- Each fork release is its `integration` branch: upstream `main` at the base recorded in `Validation/References/Dependencies/serialization.json`, one merged branch per fix or manifest change, and two commits for the Apple 26 floor. The only branch today lowers the SwiftSyntax bound to 603, so an application can share one graph with swift-java, which requires SwiftSyntax 603. Each fix branch sits directly on upstream `main` with its regression tests, so it can be proposed upstream unchanged and dropped from `integration` once upstream merges it.
- Upstream requires Apple 27 because it uses two standard library types whose runtime metadata ships with the OS: `MutableRef` in `SerializationJSON`, and `UniqueArray` in both libraries. On Apple platforms the fork imports swift-collections' `UniqueArray` from `BasicContainers` instead, as upstream did until #30. Without that import, 0.1.5 through 0.1.7 did not compile at the Apple 26 floor; Linux builds cannot show this, so build a new release for Apple before adopting it. For `MutableRef`, the fork adds an internal copy of the Swift 6.4 definition to `SerializationJSON` on Apple platforms, where it shadows `Swift.MutableRef`; other platforms use the standard library type.
- `SerializationJSON` parses floating-point numbers with `strtod_l` in the C locale, so a process locale with another decimal separator cannot change decoded values. The provider reaches it through a small C target, `_SerializationCShims`, and defines `_GNU_SOURCE` for that target on Linux and WASI, where glibc and wasi-libc declare `strtod_l` only under it. This is provider C source; it adds no Rust or Go to the build.
- `scripts/checks/check-serialization-upstream.py` reports newer fork releases, unreleased changes on the fork's `integration` branch, and upstream changes since the fork's base, without advancing the pin.
- The provider requires SwiftSyntax `603.0.0..<700.0.0` and swift-collections from 1.7.0, whose `BasicContainers` product it links only on Apple platforms; upstream dropped its own Collections dependency in #30. As for every dependency, the lockfiles pin the exact transitive releases, and builds resolve only from them. Native and browser lockfiles resolve the same SwiftSyntax release.
- Dependency sources are never vendored, patched or reformatted in this repository; fixes go to the fork. The provider's existing unsafe internals, and the fork's copy of `MutableRef`, are permitted only as provider source; the exception never extends to project code, which keeps Swift 6, complete concurrency checking, strict memory safety and `Lifetimes`.
- The provider's own test suites, including the focused suites for the defects below, run upstream and in the fork. Project validation tests the provider only through project code: the consumer and Go JSON policy tests, and the wire fuzzer through Control and DERP decoding.
- Benchmarks live in the root benchmark package; interop and fuzzing use their own local packages.

## Fixed provider defects

The project's tests and fuzzers found three provider defects. Each fix was a fork branch on upstream `main` with focused regression tests, proposed upstream as its own pull request. Upstream merged all three (#41, #42 and #44), so they now come from upstream and the fork carries no fixes of its own. Upstream also fixed the broader path-node lifetime defect that the third shared its crashing frame with (#46).

**Unicode-escape diagnostic trap.** Six bytes, `22 5c 75 c3 a9 22`, are valid UTF-8 for `"\ué"`, a malformed `\u` escape. The parser consumed the first non-hex byte, `c3`, built its error message from that incomplete UTF-8 sequence, and force-unwrapped a failed `String` conversion, trapping instead of returning a syntax error. `22 5c 75 ff 22` trapped the same way. The fix decodes the diagnostic bytes with `String(decoding:as:)`, which replaces invalid sequences with U+FFFD, so `"\ué"` reports `Invalid hex sequence '�'` and returns a deserialization error; valid strings and ASCII diagnostics are unchanged. A whole-document UTF-8 check would not have prevented the first case. The wire fuzzer first found the defect through Control's raw JSON path in the predecessor provider; the finding does not establish network exploitability. Upstream: issue #34, pull request #41.

**Integer-overflow recovery loop.** After an integer overflowed, the recovery loop used `break` inside a `switch` on reaching a delimiter. In Swift that exits only the `switch`, so the loop never terminated. Returning at the delimiter fixes termination and leaves the punctuation for the caller; if a later exponent makes the number representable, the parser rewinds to the first digit before retrying floating-point conversion. Neither repair adds Go-specific number syntax to the general parser; those rules stay in <doc:GoJSONPolicy#Integers>. The missing rewind is a separate crash: `1200e-1` read as `Int8` at the end of input never enters the loop and traps in the floating-point retry. Upstream: issue #31 (the loop), pull request #42 (both).

**Non-string object keys.** The key deserializer that `Dictionary` uses was created for whatever followed `{` or `,`. For input such as `{{` or `{1:2}`, it then failed and built its error from the parser's current structure path node, which is recorded with a pointer that escapes `withUnsafeMutablePointer`, and reading it crashed with a null-pointer dereference. The fix checks for the opening quote first, as the string-key path does, and reports an unexpected character at the beginning of an object key. The JSON boundary sweep in `WireTests.ParserFuzzTests.boundaries()` found it, and it still crashes the sweep at upstream `43b6149`. Whether it crashes depends on what the dead stack slot holds: standalone `{{` reproducers threw normally on Linux and macOS in debug, release and ASan builds, so a passing isolated test does not show the defect is gone. The guard removes this trigger; upstream later fixed the path-node lifetime itself (issue #32, pull request #46). Upstream: pull request #44.

Retained coverage, which future updates must keep: the original 1,022-byte crashing input and both minimal Unicode-escape reproducers in `Validation/Fuzzing/Crashes/WireViews/`, replayed by `scripts/fuzz-wire.sh --replay`, and the boundary sweep. They reach the provider through the project's decoders, which is the boundary the project owns; a regression in the provider shows up there as a failing replay, a crash or a test time limit.

```sh
scripts/fuzz-wire.sh --reproduce Validation/Fuzzing/Crashes/WireViews/new-codable-unicode-escape-utf8
```

## Visitor dispatch

The parser hands a string to `visitBorrowedUTF8Bytes` when it is contiguous in the input and to the pieces form of `visitUTF8Bytes` when it contains escapes; both defaults end in `visitUTF8Bytes(_: UTF8Span)`. A visitor that treats escaped and unescaped text differently overrides the pieces form, as the key file does to reject escaped private keys.

## Updating the provider

1. Review the provider's runtime, macro, test and license changes, and any fork branch changes, at an exact candidate release. Build it at the Apple 26 floor on macOS.
2. Update the manifests, lockfiles, dependency metadata and generated validation template together.
3. Run the project regressions, the affected consumers and the focused bug reproducers. Routine validation does not run the provider's own suites, which run in the fork.
4. Keep the runtime, generated-code, macro and project instrumentation and object checks, fuzz replay and the independent compiler-workaround checks below. A parser or graph change shared by every consumer can require the full test and sanitizer runs.
5. Compare the real DERP and Control workloads with their allocation controls; JSON microbenchmarks do not establish control-map performance. Report variable allocation counts with the clamped percentile and observed range from `scripts/benchmarks/summarize-benchmarks.py`.
6. Exercise the live boundaries: `scripts/interop/live.py run derp` against a stock Go DERP server, and `scripts/interop/live.py run control-registration` and `scripts/interop/interop-control-map.sh` against Headscale.

## Nested JSON and thread stacks

swift-serialization decodes each nested array or object with a recursive call, and so does ``JSONIgnoredValue`` for unknown fields. The parser's own limit of 512 levels does not bound the stack those calls need: a 512 KiB Apple secondary thread overflowed on 511-level documents in every project decoder (Control maps, Control raw JSON and DERP server info) in release builds, measured on Linux arm64 with Swift 6.4.3 and a process-local `ulimit -s 544`. The predecessor New Codable parser crashed the same way: `WireTests.ParserFuzzTests.boundaries()`, whose inputs nest at most 80 levels, hit the stack guard of a 544 KiB macOS worker thread with 1,158 frames in its recursive error-path construction.

The project therefore enforces the Rust reference's limit before any decoding. tailscale-rs parses with serde_json, which accepts 127 nested containers and rejects the 128th unless its `unbounded_depth` feature is enabled, which the reference does not do. `GoJSONSyntax.validatePunctuation(_:)`, which every project JSON entry point already runs over the whole document, sizes its container stack to `GoJSONSyntax.maximumNestingDepth` (127), so deeper documents fail without recursion. `GoJSONPolicyTests.nestingLimit` ports serde_json's `test_stack_overflow`; the Control and DERP decode tests check deep unknown fields end to end. Go's `encoding/json` accepts up to 10,000 levels, but no Control or DERP document approaches either limit.

At the limit, the deepest accepted documents decode within a 256 KiB stack in release builds and within 512 KiB, but not 448 KiB, in debug builds. ``JSONIgnoredValue`` visits nested values directly instead of through its own conformance, which halves its frames per level; before that change, debug builds overflowed a 544 KiB stack at the limit. The boundary sweep passes at 544 KiB on Linux in debug, serially and in parallel, and runs on every platform.

```sh
scripts/validation-swift.py test --no-parallel --filter 'WireTests.ParserFuzzTests'
```

## Why the TSan exception remains in the build runner

Swift 6.4 and 6.4.1 crash while compiling the BasicContainers dependency with ThreadSanitizer: LLVM rejects invalid bitcasts in `_HTable+Bitmap`. Swift 6.4.2 still fails with the same `Invalid bitcast`, and so does 6.4.1 with Collections 1.7.6 (checked with a one-target package on the `BasicContainers` product built with `--sanitize thread`). SwiftPM has no supported per-target sanitizer override, and settings on project targets do not change how dependencies compile.

`scripts/tsan-swiftc.py` therefore removes `-sanitize=thread` for BasicContainers only, using an isolated build cache and an explicit omission log. BasicContainers still runs, without its own race instrumentation; swift-serialization, project code and their tests stay instrumented. Do not extend the omission, change the JSON backend or weaken language settings to avoid it. `scripts/test-tsan.py --fully-instrumented` keeps the all-source compiler reproducer. The six Control HTTP-upgrade definitions have a separate continuation-runtime exception, listed in `docs/KNOWN-ISSUES.md`.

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

swift-serialization's macros are built with SwiftSyntax. Routine ASan, TSan, fuzz and interop runs may use the matching official SwiftSyntax host prebuilts: those binaries run in the compiler, not in the tested program, so they need not be instrumented. Project code, macro-generated code, the source-built swift-serialization runtime and the macro implementations keep their instrumentation and object checks.

Eligibility depends on the SwiftSyntax release, compiler and host, and does not establish that an artifact is available or was used; the official manifest has returned 404 for some toolchain and host combinations, in which case host tools build from source. Use an explicit source build for host-tool diagnostics. `scripts/test-tsan.py` accepts explicit prebuilt preferences; its `--fully-instrumented` mode disables prebuilts and rejects an override that enables them. Never relabel an artifact for a different compiler.

## Validation

Run serially, inside the repository's bounded resource scope:

```sh
scripts/validation-swift.py test --no-parallel --filter JSONSupportTests
scripts/fuzz-wire.sh --replay
```

Scope release and sanitizer runs to the affected consumers.
