# Apple 26 compatibility

The package declares macOS, iOS, tvOS, watchOS and visionOS **26** as minimum deployment targets, although it is written against the Swift 6.4 standard library, parts of which Apple first ships in its 27 runtimes. This document explains how the package bridges that gap, what it costs, and how the bridge will be removed.

Linux, Android and Wasm builds are unaffected: they compile the native Swift 6.4 code with no substitutes.

## Why a substitute is needed

Swift 6.4 added standard-library types such as `UniqueArray`, `UniqueBox`, `MutableRef` and the `Iterable` protocol behind borrowing `for`-`in`. On Linux these ship with the toolchain, so they are always available. On Apple platforms the standard library is part of the operating system, and the SDK marks these declarations `@available(anyAppleOS 27.0, *)`.

An availability check (`if #available`) can choose a code path at run time, but it cannot choose a type. A stored property of type `UniqueArray` must have one layout in the compiled binary, so a binary that has to load on macOS 26 cannot use the native type at all. The package therefore compiles its own implementations of these types for Apple platforms.

## Selection

`Sources/Compatibility` is a package-internal module (no product). Other modules import it and keep writing the native names:

| Name                                                                | Non-Apple platforms          | Apple platforms                                                                                                                                             |
| ------------------------------------------------------------------- | ---------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `UniqueArray<Element>`                                              | `Swift.UniqueArray`          | Inlinable wrapper over swift-collections `BasicContainers.UniqueArray`                                                                                      |
| `UniqueBox<Value>`                                                  | `Swift.UniqueBox`            | One-element fixed-capacity `BasicContainers.RigidArray` (no unsafe code)                                                                                    |
| `MutableRef<Value>`                                                 | `Swift.MutableRef`           | A copy of the standard library's definition: the address of the `inout` value, valid for the reference's lifetime ([unsafe code](#unsafe-code)) |
| `Iterable`, `BorrowingIteratorProtocol`, `BorrowingIteratorAdapter` | Native protocols and adapter | Same-shaped package protocols; `Span` conforms through `SpanBorrowingIterator`                                                                              |
| `CompatibilityBackend.current`                                      | `.native`                    | `.substitutes`                                                                                                                                              |

`Package.swift` sets the `APPLE_26_SUBSTITUTES` define and the `BasicContainers` dependency only for Apple platforms. A module-level name in an imported module shadows the standard library's, so call sites need no availability annotations.

Apple builds use the substitutes on both 26 and 27+ runtimes. Since a type cannot switch representation at run time, the alternative would be separate binaries per OS version. The substitutes are inlinable generic code with the same layout strategy as the native types, so the cost on Apple 27 is small (see [performance](#performance)).

### Apple-only spellings

Some native conveniences cannot be substituted because the compiler recognizes only the native protocol. Each affected site has an `#if APPLE_26_SUBSTITUTES` branch, with the native code in `#else`, so Linux compiles the original source:

- **Borrowing `for`-`in` over `Span`, `InlineArray` or `UniqueArray`** becomes an index loop on Apple. `InlineArray` sources are indexed through one `.span`, because indexing an `InlineArray` per element measured slower.
- **`SetBits` loops** call the iterator's `next()` (`while let bit = iterator.next()`), and `IterFmt` uses an explicit `nextSpan` loop.
- **Borrowed element lifetimes:** the Apple wrapper's subscript is a `_read` coroutine, so a view derived from `array[index]` cannot outlive its statement; `UDPDriver` indexes through `array.span[index]` there.
- **Inlining:** the extra wrapper layer pushed some small hot functions past the optimizer's inlining budget. On Apple, Disco's `appendBytes` and Array256's `slot`, `mutableSlot` and `intersectionTop` are force-inlined, `visitLookup` returns early for an empty node, and `Array256.storageIndex`, `get`, `forEachEntry(after:)` and `Bitset.rank256` carry specialization annotations. These stay Apple-only: the same annotations slowed two BART workloads on Linux.

### Source changes shared by every platform

These spellings compile to the same code on every platform, so they are not duplicated:

- **Byte-order loads:** `load(fromByteOffset:as:.bigEndian)` is written as `load(fromByteOffset:as:).bigEndian`. The native Apple 27 member is an always-emit-into-client wrapper around exactly that expression.
- `SetBits.BorrowingIterator.next()` is an added method; `nextSpan` is unchanged.

### Runtime-selected framework calls

Two Apple 27 APIs live outside the standard library: Foundation's `InlineArray: ContiguousBytes` conformance and CryptoKit's span-based in-place `ChaChaPoly.seal`/`open`. These are ordinary calls, not types, so they use `if #available(anyAppleOS 27, *)`. The check is always true off Apple platforms, so Linux keeps one path:

- `Keys.withContiguousKeyBytes` and `CryptoPrimitives.withContiguousBytes` pass the inline bytes on 27+. On 26 they lend an array copy, which is cleared before release.
- `ChaCha20Poly1305` uses the native in-place API on 27+. On 26 every entry point calls the older allocating `DataProtocol` API directly. The fallback writes the caller's bytes only after sealing or authentication succeeds, so a failure leaves them unchanged, as on the native path. Nonces and associated data are passed as `Data`, which stores up to 14 bytes inline, and results are read in place through `Data.span` (back-deployed). Every plaintext copy, including the decrypted `Data`, is cleared. The fallbacks are `@inline(never)` so they do not enlarge the native per-packet path.

Tests call the 26 paths directly (`sealApple26`, `openApple26`, `withContiguousBytesCopy`, `withContiguousKeyBytesCopy`), so a 27+ host checks that they produce the native results.

## Performance

Measured on a macOS 27.2 VM (Apple M5 Pro) with the release benchmark package, comparing the package built with a 26 floor (substitutes) against the same source built with a 27 floor (native types). Allocation counts are identical in both configurations.

- **BART, packet filter, Array256 and Bitset (76 workloads):** median 5.5% faster with substitutes, because of the Apple-only inlining above. Without those annotations, 55 of the 76 workloads were slower, with lookups 2–3× slower.
- **Full suite (398 workloads):** median unchanged. The repeatable remaining cost is IPv6 overlay routing, about 20 ns per routed packet. With the forced slot accessors, LLVM merges two specializations of the BART lookup into one larger function called through a thunk. An iterative lookup would avoid this but would change shared code, so it waits for evidence that routing matters in an application profile.
- **Apple 26 ChaCha20-Poly1305 fallback:** calling the older CryptoKit API directly, without an intermediate copy, cut sealing from 30 to 5 allocations per packet (19–36% faster) and opening from 7 to 6. On an iOS 26.5 Simulator, a 1,400-byte seal plus open took 9–25 µs, against 18–26 µs for the native path on iOS 27.2. Simulator timings are not device evidence.

## Tested platforms

- The iOS 26.5 Simulator runtime runs the substitutes and the 26 crypto and key fallbacks against that runtime's own Swift and CryptoKit. The Compatibility, Bits, BART, PacketFilter, CryptoPrimitives, Keys, Noise, Tunnel, Disco, Wire, Netstack, Dataplane and Transport tests pass there. The exceptions are two known issues that fail identically on iOS 27.2 (see [known issues](KNOWN-ISSUES.md)).
- The `Tailscale` scheme builds for tvOS, watchOS and visionOS Simulators at the 26.0 deployment target.
- The core package builds for watchOS devices, `arm64` and 32-bit `arm64_32` (`make build-watchos`). No Simulator runs `arm64_32`, so its tests have not run there.
- Physical devices have not been tested.

## 32-bit watchOS

`String.utf8Span` is unavailable on `arm64_32`, where a small string's bytes are not contiguous in memory. `ContiguousUTF8`, also in `Sources/Compatibility`, holds a copy of the bytes on that architecture and the string itself everywhere else, and lends either as a `UTF8Span`:

```swift
let utf8 = ContiguousUTF8(text)
let bytes = utf8.utf8Span.span
```

Library code uses it instead of `text.utf8Span`. 128-bit atomics, such as `Atomic<Duration>`, are also missing there; use `Mutex`. Simulator builds are 64-bit and show neither error, so run `make build-watchos`.

## Known limits

- **Vapor 5** requires Apple 27, so the separate `swift-tailscale-vapor` package declares that floor. Core and the other adapters stay at Apple 26 and do not depend on Vapor.
- **Fallback cost:** the Apple 26 ChaCha20-Poly1305 path still allocates a few small buffers per operation (the older CryptoKit API's inputs and results).
- **Apple 27 runs the substitutes too.** The storage substitutes are chosen at compile time. Apart from IPv6 routing and BART source misses in the packet filter, no measured workload is more than 1% slower. Since `MutableRef` became a copy of the standard library's, inlining in the BART source lookup changed: `Bitset.test` became an out-of-line call there, costing 0.4–0.8 ns per packet that matches no source in the filter (`filter.scale.bart.sourceMiss1024` +5–9%), while BART removals and modifications became 3–11% faster. Forcing `Bitset.test` inline moved the call up to `Array256.test` and slowed lookups and inserts further, so it was not kept. Application-level throughput was not compared.
- **Validation packages** (`Benchmarks`, `Validation/Interop`, `Validation/Fuzzing`) copy the root manifest and build at the 26 floor; example and consumer packages keep their own floors.

## Retirement

When the Apple 27 standard-library types become usable from a 26 deployment target (through back-deployment), or the floor returns to 27:

1. Move `ContiguousUTF8` to another module while 32-bit watchOS is supported. Then delete `Sources/Compatibility`, its tests, the `Compatibility` target, `applePlatforms`, the `APPLE_26_SUBSTITUTES` define, the Apple-only `BasicContainers` dependency and the target's `BuiltinModule` feature.
2. Remove `import Compatibility` lines (any access level). Native names then resolve to the standard library unchanged.
3. Delete every `#if APPLE_26_SUBSTITUTES` branch, keeping the `#else` code, and the define in `languageSettings`. Optionally restore the byte-order loads; they are behavior-neutral.
4. When the 27 floor returns, replace each `#available(anyAppleOS 27, *)` branch with its native body and delete the `…Apple26`/`…Copy` helpers and their tests.

Each step builds independently, so the module can be retired one API at a time.

## Unsafe code

The substitutes use the same language settings as the rest of the package: Swift 6 language mode, complete concurrency checking, strict memory safety and `Lifetimes`. All but one contain no `unsafe` code.

`MutableRef` is the exception. Making a reference from an arbitrary `inout` value needs that value's address, so the substitute copies the Swift 6.4 standard library's definition: `init(_:)` takes the address with `Builtin.unprotectedAddressOf` (the `Compatibility` target enables `BuiltinModule` for this), and `@_lifetime(&value)` keeps the exclusive access to the value open while the reference exists. The `value` accessor copies the standard library's `borrow`/`mutate` accessors with `@_unsafeSelfDependentResult`, so a value derived from it depends on the reference rather than on one access, which reborrowing (`MutableRef(&reference.value)`) needs. This override is sound for the same reason as in the standard library: the address stays valid for the reference's whole lifetime.

Copying the definition, rather than writing a safe stand-in, means Apple builds accept exactly the programs that Linux builds accept with the native type. The earlier substitute, a one-element mutable span, could not be made from `inout` directly, so call sites needed Apple-only `withSpan`/`withValue` branches, and `withValue` moved the value through temporary storage. Code outside the substitute stays free of unsafe code. The copy differs from the standard library only in using `@inlinable` and `@inline(always)` where the standard library uses `@_alwaysEmitIntoClient` and `@_transparent`.
