# Swift 6.4 and Apple deployment targets

These annotations come from the `Swift.swiftinterface` shipped with the Swift 6.4.0 toolchain, which carries Apple availability even on Linux.

| API                                             | Annotation in the Swift 6.4 standard library                                      |
| ----------------------------------------------- | --------------------------------------------------------------------------------- |
| `UniqueArray`, `UniqueBox`                      | `@available(anyAppleOS 27.0, *)`                                                  |
| `Ref`, `MutableRef`                             | `@available(anyAppleOS 27.0, *)`                                                  |
| `Iterable`                                      | `@available(anyAppleOS 27.0, *)`                                                  |
| `InlineArray` type                              | `@available(anyAppleOS 26.0, *)`; newer operations may require 27                 |
| `RawSpan`, `MutableRawSpan`, `OutputSpan` types | Back-deployed type declarations; individual operations have separate availability |
| `withTemporaryAllocation` overloads             | Back-deployed with `@_alwaysEmitIntoClient`                                       |

The manifests declare **26.0** for all five Apple platform floors. [Apple 26 compatibility](APPLE-26-COMPATIBILITY.md) substitutes the rows marked Apple 27 on Apple platforms and keeps the native APIs on Linux; the macOS 27.2 SDK also marks byte-order raw-span loads, borrowing `for`-`in` conformances, Foundation's `InlineArray: ContiguousBytes` and CryptoKit's in-place `ChaChaPoly` API as Apple 27. Which Apple 26 runtimes have been tested is listed under [tested platforms](APPLE-26-COMPATIBILITY.md#tested-platforms).

The package manifest uses Swift 6 language mode (which supplies complete concurrency checking), `.strictMemorySafety()`, and `.enableExperimentalFeature("Lifetimes")`. These language settings require no diagnostic suppression. The benchmark dependency's own language settings are controlled upstream; the benchmark target preserves the same strict language settings as the core targets. The separate `Benchmarks/` development package owns the benchmark target and its tooling dependency: its manifest is a checked copy of the root manifest (`scripts/checks/check-package-copies.py`) plus the `Benchmarks` executable, so the root package never resolves the benchmark framework. Benchmarks build that package against its pinned `Benchmarks/Package.resolved`; see the [benchmark README](../Benchmarks/README.md).

`Lifetimes` enables the project's `@_lifetime` annotations. Swift 6.4.1's [lifetime-dependence analysis](https://github.com/swiftlang/swift/blob/swift-6.4.1-RELEASE/lib/AST/LifetimeDependence.cpp#L758-L765) accepts either `Lifetimes` or `LifetimeDependence`; the former does not enable the latter by name. Adding `LifetimeDependence` is unnecessary for the current code, and substituting it would not enable `@_lifetime`. The compiler separately gates the older `@lifetime` spelling, reserved for standard-library/C++/compatibility modules, behind `LifetimeDependence`; see its [attribute checks](https://github.com/swiftlang/swift/blob/swift-6.4.1-RELEASE/lib/Sema/TypeCheckAttr.cpp#L8968-L8988).

## Upcoming features and compile-time diagnostics

The shared settings enable `ExistentialAny`, `InternalImportsByDefault`, `MemberImportVisibility`, `ImmutableWeakCaptures`, `NonisolatedNonsendingByDefault`, and `InferIsolatedConformances` explicitly. The last two supply the additional effects of `ApproachableConcurrency` in Swift 6 language mode. The bundle's other three features, `DisableOutwardActorInference`, `GlobalActorIsolatedTypesUsability`, and `InferSendableFromCaptures`, are already enabled by that language mode. This equivalence is defined by Swift 6.4.1's [bundle expansion](https://github.com/swiftlang/swift/blob/swift-6.4.1-RELEASE/lib/Frontend/CompilerInvocation.cpp#L1009-L1015) and [feature defaults](https://github.com/swiftlang/swift/blob/swift-6.4.1-RELEASE/include/swift/Basic/Features.def#L303-L327). No default actor isolation override is set.

`MemberImportVisibility` makes extension-member lookup respect explicitly imported modules, avoiding accidental reliance on transitive imports. `ImmutableWeakCaptures` makes weak capture bindings immutable: closures cannot reassign those bindings, but the weak reference can still become `nil` when its object is deallocated. It does not make the referenced object immutable. Both features are enabled for all project targets, including the benchmark. `InferIsolatedConformances` infers global-actor-isolated protocol conformances when the conforming type and its implementation require that actor. Such a conformance must be used within its actor isolation.

Nonisolated async functions inherit the caller's actor by default. Mark async work `@concurrent` when it must switch to the generic executor. The explicit feature flags preserve Swift 6's complete concurrency checking.

Use `scripts/checks/check-compile-times.sh` for debug-build warnings when type-checking a function body or expression takes more than 100 ms. These frontend diagnostics are passed on the command line: adding them through `unsafeFlags` in a library manifest can prevent other packages from using its products as dependencies. The script accepts additional `swift build` arguments, for example `--target Wire`. As with any incremental build, only rebuilt files are measured.

## Consumer-owned optimization

Optimization flags belong to executable consumers, not reusable library targets. All library and test targets use the unchanged `languageSettings`: Swift 6 mode, complete concurrency checking, strict memory safety, Lifetimes, and the existing upcoming features. No library target has `unsafeFlags`.

The `Benchmarks` executable alone uses `benchmarkReleaseSettings`, adding `-enable-cmo-everything`, `-package-cmo`, and `-whole-module-optimization` under `.when(configuration: .release)` in `Benchmarks/Package.swift`. That separate development package copies the root manifest, compiles the root modules from symlinked sources and reaches the selected implementation surface through `package` access. Its build settings do not propagate to dependencies, to test targets, or to the exported library products. Future consumers choose their own optimization settings; libraries must not impose these switches.

Cross-module optimization lets a caller use function implementations emitted by another module. With Swift 6.4 this has a limitation: flags on the benchmark alone do not give it the additional implementations that Wire serializes when the producer is also built with them. The 22–55% improvement measured with flags on both producer and consumer therefore does not carry over to this narrower configuration.

Passing these flags with `-Xswiftc` across the entire build graph crashed Swift 6.4 while compiling Keys, which imports Crypto: a deserialization failure reported that `CCryptoBoringSSLShims` was not loaded. A consumer may choose how to rebuild its dependencies, but this is not a supported recipe.

The flags request optimization only; bounds/overflow checks and all language safety settings stay enabled. Because no library target uses `unsafeFlags`, SwiftPM's restriction on versioned products with transitive `unsafeFlags` does not apply to the exported products. The benchmark executable carries its own policy and is not a library dependency.
