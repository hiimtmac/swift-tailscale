# Filter evaluation and state

Decide whether a packet is granted, using either a simple ordered scan or a compiled index, and apply the control server's named ruleset updates.

## Overview

A filter answers one question for each packet: does any stored rule grant it? A rule grants when its protocol list contains the packet's protocol, its source matches (by prefix or by capability), and at least one destination entry matches both address and port. Empty lists grant nothing, and there are no deny rules. The rule values are described in <doc:PacketFilterRules>.

Rules are stored as named rulesets. "State" in this module means that named configuration. There is no connection tracking: no connection table, expiry timer or transport state.

Evaluation and storage are separate protocols, so a read-only filter need not pretend to support updates:

| Type | Role |
| --- | --- |
| ``Filter`` | `matches(_:caps:)` returns the decision; `matchFor(_:caps:)` also returns the granting ruleset's name |
| ``FilterStorage`` | `insert(_:rules:)`, `remove(_:)` and `clear()` |
| ``MapFilter`` | Scans rulesets in name order; copyable |
| ``BartFilter`` | Compiled indexes; the dataplane's evaluator; noncopyable |
| ``DropAllFilter`` | Grants nothing |
| ``CheckingFilter`` | Evaluates two filters, reports disagreements, returns the primary's answer |

Capabilities are passed as a `Span<String>`: a borrowed view of the caller's existing array, so a lookup neither copies nor allocates them. The span cannot outlive the array it views.

## The map evaluator

``MapFilter`` keeps its rulesets in an array sorted by the UTF-8 bytes of their names and found by binary search on update. `matchFor` walks the rulesets in that order and returns the first name with a granting rule, checking each rule directly. Duplicate capabilities do not change the result. The returned name is an owned `String`, still valid after the filter changes.

## The compiled evaluator

``BartFilter`` assigns every rule a small integer *rule ID* and compiles the rulesets into indexes that map packet fields to sets of IDs:

1. Source prefixes map, through a BART route table, to the IDs of the rules that list them.
2. Capability names and protocol numbers map to ID sets.
3. Each destination entry gets its own *destination ID*. Destination prefixes (another route table) and ports (a port trie) map to destination-ID sets.
4. Each destination ID maps back to its rule, and each rule ID to its ruleset name.

The ID sets are bitsets: bit 7 set means rule 7 is a member. Union is **or** and intersection is **and**, one machine word at a time. A query:

1. unions the rules for the packet's capabilities with the rules of **every** stored source prefix that contains the source address;
2. intersects that with the rules for the packet's protocol;
3. collects the destination IDs whose port range contains the port and whose prefixes contain the destination, and returns the lowest rule ID among them that survived steps 1 and 2.

The last step stops early once it reaches the lowest candidate, instead of building a bitset of every destination rule and intersecting again as Rust does.

Destination IDs keep an address and its port together. A rule containing `10.0.0.0/8:80` and `20.0.0.0/8:443` must not grant `10.1.2.3:443` by combining one entry's address with the other entry's port.

### Data layout

| Index | Swift storage |
| --- | --- |
| Rule ID sets | `RuleBitset`: IDs 0–63 in one inline word, higher IDs in a Swift Collections `BitSet` that keeps their original numbers, so union and intersection need no translation |
| Source and destination prefixes | BART `Table<RuleBitset>`; with Embedded enabled, `IndexedRuleTable` (see <doc:PacketFilterEvaluation#Embedded-compiler-assertion>) |
| Capabilities, protocols, exact ports | `IndexedStorage<Key, Value>`: a `Dictionary` from copyable key to slot, and a `UniqueArray<Value?>` of slots that reuses the lowest free slot and trims vacant slots at the end |
| Ports | ``PortTrie``: each inclusive range split into aligned binary segments; segments of 0–7 bits in one byte layer, 8–15 bits in a second layer keyed by the high byte, exact 16-bit ports in an `IndexedStorage` |
| Destination identity | One `(rule ID, DstMatch)` key per destination ID |
| Configuration | Each ruleset's rules and the rule IDs assigned to them |

A port lookup visits the short segments, then the long ones, then the exact port, in the same order as Rust. Destination identity is structural: identical entries within one rule share a destination ID, identical entries in different rules do not, and prefix order and host bits count even though BART normalizes the prefixes it stores. Replacing a ruleset removes its old index entries before assigning new IDs, and removal uses the stored configuration to find exactly the entries to delete.

### Ownership

``BartFilter`` is `~Copyable`: its indexes must change together, and assignment must not silently duplicate them. Updates are `mutating`; lookups borrow the filter. ``PortTrie`` accepts noncopyable payloads (`PortTrie<Value: ~Copyable>`), and the ``Filter`` and ``FilterStorage`` protocols suppress their implicit `Copyable` requirement, so generic code accepts both the copyable map and the compiled filter.

Index mutation uses BART's scoped callback, which receives an optional mutable reference to the existing payload. It can edit in place and return `.noop`, transfer a new value with `.insert`, or return `.remove`. Occupied slots are accessed through the compiler's checked borrow and `inout` access to a force-unwrapped optional, which neither consumes the payload nor bypasses lifetime checking. (The repository's preferred `Optional` accessors such as `mutableRef` are not in the Swift 6.4 standard library.) Read callbacks use typed `throws(E)`, so a caller can stop a traversal with its own error type.

`RuleBitset.bits()` returns an owned snapshot for iteration: it copies the inline word and shares the high `BitSet` buffer copy-on-write, so the source can change while the iterator is alive. ``CheckingFilter`` takes a synchronous, sendable reporting closure rather than a logging dependency; both evaluators borrow the same capabilities, and an owned ``FilterCheckMismatch`` is created only when they disagree.

Swift Testing's current macro helpers assume copyable, escapable arguments in some direct Boolean expectations, so tests compare an evaluated `Bool` with `true` instead of capturing a noncopyable filter or a span. No safety or language setting is weakened, and no production inlining or specialization annotation is used.

## Names and capabilities

Rust compares strings as UTF-8 bytes. Swift's `String` equality uses canonical equivalence, so `é` and `e` followed by a combining accent are equal. Ruleset names and capabilities therefore compare, sort and hash through an internal `FilterString` that uses the UTF-8 bytes, with no normalization. Distinct spellings stay distinct rulesets and distinct capabilities.

## Applying control updates

`applyUpdate(packetFilter:updates:)` applies one control message in this order:

1. If the updates contain `"*"` with a nil ruleset, clear everything and ignore the legacy `packetFilter`.
2. Otherwise a present legacy `packetFilter` replaces the ruleset named `"base"`, even when it is empty.
3. Named updates are applied in UTF-8 byte order of their names. A nil or empty ruleset removes the name; a nonempty one replaces it. The nil `"*"` entry is skipped because it already cleared; a non-nil `"*"` is an ordinary name.
4. A name absent from the updates is left unchanged.

An absent entry and an entry whose value is nil mean different things. The `[FilterUpdate]` overload can carry two names that differ only in Unicode spelling; the `[String: Ruleset?]` convenience is for callers whose keys cannot collide under Swift string equality. This layer decodes no JSON and starts no tasks, clocks or network operations.

## Reference behavior

The evaluators and update logic follow tailscale-rs v0.7.1 (first ported at v0.6.1, unchanged since): `ts_packetfilter` (`BTreeFilter` is ``MapFilter``, `apply_update`), `ts_packetfilter_state` and `ts_bart_packetfilter`. Rust collects capabilities into a `BTreeSet` per query, returns names as borrowed `&str`, stores trie payloads in a one-element `SmallVec` and ID sets in `DynBitset`; Swift scans the borrowed span, returns an owned name, uses `UniqueArray` and `RuleBitset`. None of those change results.

Both Swift evaluators grant exactly the same packets. They can differ in which granting name `matchFor` reports:

| Case | ``MapFilter`` | ``BartFilter`` |
| --- | --- | --- |
| Several rulesets grant | First name in UTF-8 order | Name of the lowest matching rule ID |
| Overlapping source prefixes | Any matching rule grants | Union of all matching source prefixes |
| Overlapping destination prefixes | Any matching entry grants | Union of all matching destination prefixes |
| Ports `0...65534` or `1...65535` | Exact inclusive range | Exact inclusive range |
| Reversed port range | No port | No port |
| Empty capability string | An ordinary string | An ordinary string |

**F1 — every matching source prefix grants.** Pinned Rust `ts_bart_packetfilter` looks up the source with longest-prefix match, so a narrower rule hides a broader one: with `src 10.0.0.0/8 → X:443` and `src 10.1.0.0/16 → Y:22`, a packet from `10.1.2.3` to `X:443` is dropped. Swift unions every matching source prefix, which is what Go's filter and the Rust map evaluator do.

**F2 — exact port bounds.** Pinned Rust saturates its port decomposition at 65,535, so `0...65534` and `1...65535` become every port and grant the excluded one. Swift decomposes the exact inclusive range, as Go and the map evaluator do.

``BartFilter`` is the dataplane's evaluator, so both defects were live; Swift follows Go. The corrections are limited to these two grant computations: the reported name still comes from the lowest matching rule ID, and no other evaluator behavior changes. The Rust differential transcript keeps the pinned Rust results unchanged (see <doc:PacketFilterEvaluation#Validation>).

## Embedded compiler assertion

With Embedded Swift enabled, the full module used to fail object generation on `aarch64-none-none-elf` and `wasm32-unknown-none-wasm`: Swift 6.4 (and 6.4.2) asserts `hasValidSignatureForEmbedded(f)` at `GenDecl.cpp:1537` while specializing destruction of `_RigidArray<BART.Child<PacketFilter.RuleBitset>>`, a BART tree whose nodes own noncopyable payloads. This is a compiler assertion, not a memory-limit failure, and it is the same limitation recorded for noncopyable BART payloads.

The module now selects its prefix storage by platform. With `hasFeature(Embedded)`, `IndexedRuleTable` stores integer handles in a `Table<Int>` and the bitsets in a separately owned `UniqueArray<RuleBitset?>`, normalizing keys like BART, reusing vacant slots and trimming the vacant suffix. Every other build, ordinary Wasm/WASI included, uses `Table<RuleBitset>` directly. Host tests compare the two implementations across mutations, host bits, both families, large bitsets, slot reuse and thrown visitors. The workaround's cost on the Embedded targets has not been measured.

Embedded builds are no longer checked, so nothing compiles the Embedded branch. The selection stays because it serves both branches; the assertion above remains its record, and the workaround is not evidence that noncopyable BART payloads work under Embedded. `scripts/checks/check-wasm-filter.sh` compiles and runs the full filter and the caller `scripts/embedded/PacketFilterEvaluationProbe.swift` on ordinary Wasm, where the selection probe requires direct `Table<RuleBitset>` storage.

## Validation

All 30 matching upstream test paths are active, with their upstream names:

| Upstream | Swift |
| --- | --- |
| `ts_packetfilter::filter::map_impl::test` (4) | `MapFilterTests`, from the exact operations in `Tests/PacketFilterTests/Fixtures/MapFilterCases.swift`; each record checks both the name and the decision |
| `ts_packetfilter_state::test::basic` | `FilterStateTests`; the four JSON protocol defaults are explicit |
| `ts_bart_packetfilter::test` | `BartFilterTests`: basic, repeated destination, rule isolation, compaction, generated rules |
| `ts_bart_packetfilter::cap_lookup::test` | Compaction and random operations |
| `ts_bart_packetfilter::dst_port::test` | Six lookup cases, compaction, random operations |
| `ts_bart_packetfilter::port_trie::test` and `port_prefix::test` | Lookup, size diagnostic and all eight prefix cases, including the saved `2351` and `1/0` regressions |

Rust property tests become deterministic cases with representative inputs; they are not exhaustive. Single and paired ports are exhaustive. Added tests cover update precedence, UTF-8 identity, destination correlation, more than 64 and 128 rule IDs, slot reuse, diagnostics, noncopyable trie operations and index integrity.

`Tests/PacketFilterTests/Fixtures/FilterReferenceCases.swift` loads a transcript recorded from the unmodified Rust map and BART evaluators by `Benchmarks/RustReference/examples/filter_fixtures.rs`, run at the tailscale-rs pin in `Benchmarks/RustReference/upstream.json`, which the generated header names (the corpus was first recorded at v0.6.1): 8,273 operations (831 inserts, 88 removals, 13 clears, 15 update batches and 7,326 packet queries). Each query records both Rust names. `FilterReferenceTests` requires the Swift map evaluator to match the Rust map's name and decision, Swift BART to grant exactly what the map grants, and, where Swift BART reports a different name than Rust BART, that ruleset alone to grant the packet; it also requires that some such differences exist, so the F1/F2 records stay in the corpus. Inputs cover every IPv4 and IPv6 prefix length, overlapping sources, port boundaries, the full signed protocol range, Unicode, empty and NUL strings, spilled bitsets and six seeded mutation streams. Regenerate or check it with:

```sh
python3 scripts/references/fixtures.py check filter
```

Changes to evaluation also need release and sanitizer runs over the filter's consumers, `PacketFilterTests|ControlTests|DataplaneTests|NetstackTests|TailscaleTests`. Benchmarks are `scripts/benchmarks/bench.py run filter` and, with the Rust allocation probes, `scripts/benchmarks/bench.py run routing-filter`.
