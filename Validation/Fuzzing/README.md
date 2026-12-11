# Wire, tunnel, DERP and JSON fuzzing

`WireViews` runs the actual `Wire`, `Tunnel` and `DERP` modules through swift-fuzz **1.0.0** (`7537f1580253ea3efc841741e8f845cc2bc642ee`) and LLVM libFuzzer, with AddressSanitizer enabled. Source-built C dependencies also receive `-fsanitize=fuzzer-no-link,address`, including NIOHTTP1's llhttp parser; the Swift executable supplies the single fuzz runtime. No library product depends on it.

## What is checked

The input is arbitrary packet bytes, with no dispatch prefix. Each input and its first seven suffixes go through **eight parser families**: IPv4, IPv6, UDP, TCP, ICMPv4, ICMPv6, WireGuard messages and DERP frames. Native DERP handshake/JSON validation and the HTTP-upgrade pipeline also run once per input. The default graph also runs the NewCodable JSONPrimitive parser to every suffix. This reaches eight byte alignments and additional truncations. Wire views borrow the input; Tunnel copies fixed header fields into inline values. DERP copies input into the NIO receive buffer, then decodes owned slices and re-encodes each accepted frame. The shared `WireFuzzSupport` target in `Tests/WireFuzzSupport`:

- Checks exact constructor errors and their precedence against independent byte-level predicates, including IPv4 version/IHL, TCP data offset and ICMPv4 timestamp lengths. Successful construction must also agree with the oracle.
- Reads every field, address, option span, raw message and payload accessor. Simple shifts and byte indexing independently check the values.
- Checks every ICMP semantic case and its associated values, including unknown types/codes, timestamps, MTUs, pointers and neighbor-advertisement flags.
- Checks IPv4, UDP, TCP and ICMP checksum calculations against a deliberately simple two-byte accumulator. Transport/ICMPv6 checks use zero pseudo-header addresses to isolate length/protocol terms. Existing Rust differential tests additionally cover varied addresses and the IP-view convenience overloads.

- Checks all four WireGuard message layouts against independent size/type and little-endian field predicates, then compares serialized fixed fields with the original bytes. Transport payloads stay in the caller's input. Reserved bytes are retained at this format layer; receive-policy checks belong to the tunnel endpoint.

- Checks DERP length/type fields, partial-input consumption, receive limits and EOF errors against independent byte arithmetic; re-encoded frames must match the original bytes. Unknown type bytes remain valid at this layer.

- Decodes up to 4,096 bytes as an upstream JSONPrimitive, then checks that every accepted value survives encoding and decoding with equal structure and number text. Typed decoding errors are normal rejection. Unchanged upstream JSON/JSON5 resources seed the strict JSON parser; JSON5 may be rejected.

- Exercises checked native and 8/16/32/64/128-bit JSON integers once per input, through scalar, optional-array and string-keyed object destinations. Accepted scalar values must match the standard library's independent decimal conversion. Boundary/overflow seeds retain following delimiters. Shared Go punctuation and unknown-value validation also run on the bounded input.

- Runs NIO HTTP response parsing and the actual DERP upgrade handler in an `EmbeddedChannel`, checking that arbitrary splits and EOF always resolve setup and close the channel. Seeds include bare and normal 101, rejection, truncation and immediate DERP bytes. Deterministic tests separately verify byte preservation.

- Checks the production guarded swift-serialization DERP JSON and authenticated-handshake boundaries alongside the provider's primitive coverage. The checked-integer and Go wire-policy checks remain active after the completed migration.

The packet parsers are structural header/message parsers: inconsistent length claims and arbitrary raw options are often valid inputs. The oracle preserves header-only acceptance. A separate target exercises opt-in semantic TCP option decoding, including fixed-size/SACK error precedence, decoded values, cursor progress and permanent termination. It checks raw spans and bounded TCP header options, with all 7,272 frozen reference inputs exported as seeds (deduplicated). See [TCP options](../../Sources/Wire/Wire.docc/PacketViewsAndBuilders.md) for the run evidence and limits.

The same safe harness runs in the original three ordinary Swift Testing tests: the six full Rust parser corpora (26,880 rows), all 81 short sizes crossed with 256 byte values, and maximum-length/oversized inputs. These pass through the regular debug, release and sanitizer runs. They establish oracle consistency with the existing Rust-checked corpora; live libFuzzer runs do not call Rust per input. A deterministic test adds 1,024 seeded inputs and 32 aligned tunnel messages, plus a separate 2,632-case Rust differential test. Another adds 2,048 deterministic DERP inputs, and a separate 3,097-case Rust differential corpus asserts the Go framing departures explicitly. See [WireGuard message formats](../../Sources/Tunnel/Tunnel.docc/WireGuardMessages.md).

## Reproduction

Use an official Swift 6.4 toolchain with libFuzzer and `llvm-symbolizer`. Run **one** command at a time; fuzzing builds are memory-hungry:

```sh
scripts/fuzz-wire.sh --time 60
scripts/fuzz-wire.sh --replay
scripts/fuzz-wire.sh --coverage
scripts/fuzz-wire.sh --reproduce Validation/Fuzzing/Crashes/WireViews/crash-HASH
```

Run commands sequentially. On other hosts apply an equivalent resource limit. The JSON parser is included by default. Replay also supplies the former `.build/wire-fuzz-new-codable/Corpus/WireViews` directory as read-only input when present, preserving discoveries from the experimental campaign. New discoveries go to the default corpus, and saved crashes remain shared. Original JSON/JSON5 seed bytes remain unchanged. `make ci` includes replay (`make fuzz-replay`) after the ordinary test/sanitizer checks.

The script builds with one compiler job, Swift `-sanitize=fuzzer-no-link,address`, C `-fsanitize=fuzzer-no-link,address`, and `-parse-as-library`, then runs **one** fuzz process. Only the owned `WireViews` executable links the libFuzzer entry point through `-sanitize=fuzzer,address`. Host macro executables retain their own entry points, so the external NewCodable manifest and source need no edits. The linked NewCodable, Control and DERP objects are instrumented for ASan and coverage. Retained project regressions run separately; dependency-owned suites are not routine project validation.

The runner uses swift-fuzz's runtime and entry-point plugin directly; its command plugin does not expose an explicit compiler job limit. A separate `.build/wire-fuzz/build` keeps instrumentation out of benchmarks and normal builds. `Validation/Fuzzing/Package.swift` is a checked copy of the root manifest (`scripts/checks/check-package-copies.py`) plus the fuzz-only dependency, executable and entry-point plugin, compiling the root modules from symlinked `Sources` and `Tests`. There is no environment-controlled manifest switch. The runner calls `WireFuzzSupport` through ordinary `package` access; ordinary tests retain the same shared checks. All project targets retain standard language, concurrency and memory-safety settings. Original JSON/JSON5 fixtures come from the verified external checkout.

The generated C entry point is the harness's only unsafe boundary. Its invariant is supplied by libFuzzer: the pointer designates `size` readable bytes for the duration of the synchronous callback. swift-fuzz wraps that memory in a borrowed `Span`; our code neither stores the pointer nor lets a view escape. We do not maintain a second handwritten unsafe adapter. It is an FFI boundary, not a parser performance optimization.

The input is bounded to 65,535 bytes even during direct crash replay. Runs use `-max_len=65535`, a 2,048 MiB fuzzer RSS limit, a ten-second per-input timeout, and a default 60-second campaign. The enclosing scope caps the entire build/run process tree at 8 GiB RAM and 4 GiB swap. Leak checking follows swift-fuzz's default (`detect_leaks=0`); AddressSanitizer still checks invalid memory accesses. The normal Swift sanitizer suite retains its separate sanitizer configuration.

## Seeds, discoveries and failures

**Fixed provider failure:** fuzzing found a trap in the JSON parser's Unicode-escape error-reporting path (in the predecessor New Codable provider, and still present in upstream swift-serialization). The original and minimal inputs remain in `Crashes/WireViews` and stay active; the currently selected provider fixes the trap and passes their replay. See the [reproducer and disposition](../../Sources/JSONSupport/JSONSupport.docc/SerializationDependency.md#fixed-provider-defects). No crash input or parser coverage is excluded.

The original seed set contained **462 seeds / 86,418 bytes**. `scripts/references/generate-wire-fuzz-seeds.py` now additionally samples the WireGuard reference corpus and includes explicit fixed-size and transport boundaries. All source corpora are committed with provenance and license headers. They include all recognized ICMP type/code pairs, malformed headers, valid checksummed packets and transport messages, and sizes through 65,535 bytes. The recipe and original bytes are committed; exported binary copies are generated under `.build/wire-fuzz/Seeds/WireViews`. libFuzzer ignores the one empty file but exercises empty input itself. Fuzzing never writes to the seed directory.

Discoveries stay in `.build/wire-fuzz/Corpus/WireViews`; retain that directory between campaigns or archive it before cleaning `.build`. It is an expendable local cache, not a durable regression suite. Failures are written to `Validation/Fuzzing/Crashes/WireViews` and are **not ignored by Git**. Replay includes saved crashes, seeds and discoveries. After fixing a failure, commit a small regression input/test with provenance; do not discard it merely because mutation can rediscover it. A crash/nonzero fuzzer exit propagates through the script and CI.

## Initial evidence and limits

On Linux arm64 / Swift 6.4, the first 60-second request completed **14,188 runs in 61 seconds**, seed `345153333`, with no oracle trap or ASan finding. Coverage counters increased from **2,262 to 2,277**, and value/coverage features from 12,816 to 14,225. The final active corpus had 591 entries / about 1,182 KiB; libFuzzer reported 132 MiB process RSS. These counters include harness/runtime code and are not a percentage of parser correctness or source coverage.

This finite campaign is evidence of exercised inputs, not a proof of safety. Lengths above 65,535 (including ICMPv6's >4 GiB rejection) remain covered by the existing safe scalar length tests rather than huge fuzz allocations. Borrowed view lifetime correctness is checked separately by `check-ownership.py wire`.

## WireGuard messages

The expanded corpus exports **574 deterministic seeds / 107,760 bytes**. Final native CI replays 887 runs before the live campaign. The 60-second campaign finishes **6,730 runs in 61 seconds**, without a crash or oracle failure; subsequent coverage replay performs **1,039 runs**. All four Tunnel validated constructors, all four field writers, `Message.init`, message properties, and `Message.write` are reached. This does not claim complete branch coverage; ordinary unit tests cover default construction and insufficient output capacity. The fixture/fuzz scope peaks at 181,633,024 bytes with no swap or memory-limit events. See the [message formats article](../../Sources/Tunnel/Tunnel.docc/WireGuardMessages.md#validation) for the current native validation.

## DERP framing

The shared harness now checks DERP with independent byte arithmetic, exact reader-index/error behavior, EOF handling and encode/decode round trips. Each input checks at most 64 frames to bound work. Ordinary tests cover the 1 MiB receive and 10 MiB send boundaries above the 65,535-byte fuzz cap.

The seed set exports **1,070 entries / 209,528 bytes**. Full CI replay completes **1,861 runs**; the subsequent live campaign completes **6,587 runs in 61 seconds**, seed `1000315354`, with no crash, oracle failure or sanitizer finding. The complete serial CI/fuzz scope peaks at **2,496,458,752 bytes RAM** and **131,883,008 bytes swap**, with zero memory-limit/OOM events. These measurements include builds and all module tests, not just DERP. See [DERPFraming.md](../../Sources/DERP/DERP.docc/DERPFraming.md) for the Go framing policy, reference coverage, ownership tradeoffs and validation limits.

## STUN

`ParserFuzz.stun` checks STUN responses: every accepted response is checked by an independent byte-arithmetic attribute walk for declared bounds, transaction, last-XOR/fallback selection, normalized IP and port. All 520 pinned STUN differential inputs seed the existing ASan harness, including malformed known attributes and padding. It runs at the same eight alignments as other wire parsers. The corpus remains under the existing runner/cache and resource cap; the receive policy it checks is described in `Sources/TransportNative/TransportNative.docc/STUNMessages.md`.

## Disco

`ParserFuzz.disco` independently checks header/wrapper boundaries, transaction and key bytes, endpoint byte order, Go's receive rules and canonical writers. The common dispatcher invokes it at eight alignments; seed generation includes all 917 pinned Go/Rust cases, wrapped variants and wrapper length boundaries. A deterministic test also covers random bodies, bit flips and a maximum-size endpoint list. See [DiscoWire.md](../../Sources/Disco/Disco.docc/DiscoWire.md) for results and the preserved compiler failure from the first harness.
