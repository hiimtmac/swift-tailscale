# Rust reference fixtures

Check that the Swift route tables answer every lookup exactly as the pinned Rust BART implementation does, by replaying operation transcripts it recorded.

## Overview

BART (balanced routing table) stores IP prefixes with values and answers *longest-prefix match* lookups: for an address, find the most specific stored prefix that covers it. For example, with `10.0.0.0/8` and `10.1.0.0/16` stored, `10.1.2.3` matches the `/16` and `10.2.0.1` falls back to the `/8`. ``Table`` keeps separate IPv4 and IPv6 roots; ``SimpleTable`` is one tree for one address family.

This module must agree with the Rust implementation it ports, including on the inputs where Rust behaves oddly. Rather than reimplement the expected answers, a small Rust program drives the real `ts_bart::{SimpleTable, Table}` through fixed operation sequences and records every answer. The Swift tests replay the same operations and compare each answer, a technique known as *differential testing*. (It has nothing to do with Swift's `_Differentiation` module, which computes derivatives.)

## What the corpus covers

Fourteen scenarios contain 45,472 operation records:

| Scenario group | Cases | Coverage |
| --- | ---: | --- |
| All prefix lengths | 4 | IPv4 /0–/32 and IPv6 /0–/128 in both insertion orders, replacement, in-place edits, removal in the opposite order, duplicate removal, fallback and compression |
| Dense trees | 2 | All 256 root child slots in each family, overlapping partial-byte routes, hits and misses, collapse to one route per slot, reverse removal and reuse |
| Seeded sequences | 6 | Two seeds each for IPv4 `SimpleTable`, IPv6 `SimpleTable` and mixed-family `Table`: 96 initial routes, 640 mixed steps, queries after mutations, a clear and reuse |
| Pinned quirks | 2 | The edge cases in <doc:BARTReferenceFixtures#Reference-behavior>, in both `SimpleTable` and `Table` |

The seeds are `5eedba4712345678` and `cafef00ddeadbeef`. Inputs come from an explicitly defined 64-bit xorshift generator, so they depend neither on a random-number library nor on the machine word size. Shared address ancestors create collisions and deep paths; separate random queries add misses. Prefixes appear both canonical and with host bits set.

Across all scenarios there are 3,801 insertions, 2,699 removals, 2,024 modifications, 12,152 address queries, 24,625 complete prefix queries, one prefix query that omits the known exact-lookup failure, 26 clears and 144 descendant snapshots.

One record can check several answers. An address query checks membership, the longest match and the full ordered list of matches. A prefix query checks the exact match, the longest-prefix value and the returned prefix and value together. Mutations check their return value and the counts (separate IPv4 and IPv6 counts for `Table`); a modification also checks how many times its callback ran and the value it saw before editing.

Snapshot records compare tree shape: descendant children and nodes, their paths, leaf prefixes, fringe values and local prefix entries. They use `SimpleTable`, because `Table` does not expose its two roots and no accessor was added just for tests. `Table` still receives every table-level query, including ordered traversal of all matches.

## Transcript format

Each scenario starts with a `name|mode` line, where the mode is `simple` or `split`, followed by one record per line: `operation|input…|expected`. A `-` is a missing value or empty list. Addresses are lowercase network-order hex (8 digits for IPv4, 32 for IPv6), and prefixes append `/length`.

| Code | Inputs | Expected answer |
| --- | --- | --- |
| `I` | prefix, value | previous value; counts |
| `R` | prefix | removed value; counts |
| `M` | prefix, action (`I`, `R` or `N`), replacement, delta | callback count; value seen; returned value; counts |
| `A` | address | contains; longest match; comma-separated matches |
| `P` | prefix | exact value; longest-prefix value; `prefix=value` |
| `Q` | prefix | `omitted`; longest-prefix value; `prefix=value` |
| `C` | none | counts after clearing |
| `D` | none | serialized descendant children and nodes |

Counts are a single total, or `total,IPv4,IPv6` for `Table`. A snapshot lists child records separated by `;`, then `/`, then the comma-separated node paths. A child record is `path:N:entries` for a node, `path:L:prefix=value` for a leaf or `path:F:value` for a fringe; local entries are `baseIndex=value`, and the root path is `-`. Snapshots compare as whole strings. A failure names the scenario, the one-based record number, the input, and the actual and expected answers.

## How the replay works

`Tests/BARTTests/Fixtures/BARTReferenceCases.swift` lists the fourteen scenarios, whose text lives in `Tests/BARTTests/Resources/BARTReferenceCases/` and is loaded through `FixtureResource` at test time rather than compiled as large Swift literals. The Rust expectations stay in that text; Swift serializes only its own answers for comparison.

On the Rust side, a generic `Transcript<T: ReferenceTable>` owns its table and copies the small `i64` payloads it reads into the output. Its modification callback reads the old value, applies a delta and returns an insert, remove or no-op action, so a returned old value includes any edit made before replacement or removal.

`ReferenceTests` declares a private `ReferenceTable: ~Copyable` protocol with conditional conformances for `SimpleTable<Int>` and `Table<Int>`, so one generic function replays both. `~Copyable` on the protocol only removes the assumption that conforming types can be copied; it does not make the `Int` payloads noncopyable. The replay takes the table `inout`, so it has exclusive access and never copies it. The modification callback mirrors Rust with ``RouteModification``:

```swift
if var entry = consume entry {
  seen = entry.value
  entry.value += delta
}
return .noop
```

`consume` moves the optional mutable reference into a local binding; the route stays in the table. `.noop` keeps the in-place edit without inserting or removing. The reference cannot escape the callback. Integer payloads keep cross-language answers simple; the separate noncopyable-payload and ownership tests still cover misuse.

Traversal callbacks borrow each value. The test copies paths and values into strings to compare complete ordered results; those allocations belong to the test, not to routing. Returned prefixes are serialized byte for byte without masking, because masking would hide Rust's host-bit behavior.

## Reference behavior

Swift matches the pinned Rust table on every recorded answer, including these quirks, which are compatibility requirements rather than recommended routing semantics:

- **Prefix longest-match shadowing.** In one leaf branch, Rust's prefix-form longest-prefix lookup shadows its query and compares the leaf with itself. With only `10.1.0.0/16` stored, prefix queries for `10.2.0.0/16` or `10.0.0.0/8` can return that leaf. Address lookups still reject an address outside the stored prefix.
- **Exact lookup does not mask its query.** A leaf compares host bits while a bitmap or fringe lookup may ignore them, so inserting another route (which can turn a leaf into a fringe) changes which exact queries succeed.
- **Returned prefixes can keep host bits.** A bitmap or fringe match may return the query address with a shorter length; a leaf returns its stored, truncated prefix. Use `IPPrefix.truncated` for a canonical network address.
- **Mixed families in one tree.** `SimpleTable` is single-family by contract, but Rust accepts mixed-family inserts. A deep IPv6 path followed by an exhausted IPv4 exact-prefix query reaches an unreachable assertion. Swift keeps the precondition failure; the transcript records that query as `Q` (exact answer omitted), and a Rust compatibility test and a Swift exit test check the failure itself. The transcript also checks that no modification callback runs in that shape. `Table` keeps the families apart and returns no match.

**P1 — peer routing queries.** Because of the shadowing quirk, a host query through the prefix lookup could return a peer whose only route is `10.1.0.0/16` for `10.2.3.4`. The reference-compatible lookups (`lookupPrefix`, `lookupPrefixLPM` and their borrowing forms) keep the Rust behavior so their fixtures stay valid. Consumers that need a route containing the query use `lookupCoveringPrefix` or `withCoveringPrefix`, which never return a non-covering leaf, or address lookup, which also checks coverage. The dataplane's `peers(accepting:)` uses the covering prefix lookup and `peers(routingTo:)` uses address lookup, so neither inherits the quirk.

The oracle is the tailscale-rs revision pinned in `Benchmarks/RustReference/upstream.json`; the generator refuses any revision outside that file's reviewed inventory. The corpus was first recorded at v0.6.1 (`d34658bbb2eb4593ae6df959aa93e9ee1e0457c6`); the generator passes the checked-out revision to the Rust example, so the generated header names the oracle that produced it. The answers are unchanged at v0.7.1 (`ts_bart` is byte-identical). Rerunning the generator with `--check` after a pin change turns any change in the Rust BART answers into a fixture difference rather than a silent update. The generator and fixtures are BSD-3-Clause; `THIRD-PARTY-NOTICES.md` keeps the upstream notice.

## Validation

`Benchmarks/RustReference/examples/bart_fixtures.rs` generates the corpus in the standalone Cargo harness, whose lockfile is retained; SwiftPM never builds or links Rust. `scripts/references/fixtures.py write bart` prepares the reference checkout at the pin in `Benchmarks/RustReference/upstream.json`, runs the example offline with one Cargo job, formats the Swift output and writes the resource text. With `--check` it compares the result byte for byte with the committed fixture instead, so a reference change fails rather than silently updating expectations. Check available memory first and run it in a bounded scope:

```sh
free -h
python3 scripts/references/fixtures.py check bart
```

The nested Cargo build follows `SWIFT_TAILSCALE_JOBS` when it is set; run no other build, test, sanitizer or benchmark command at the same time. Omit `--check` only to regenerate on purpose. The header of the generated `BARTReferenceCases.swift` is emitted by `bart_fixtures.rs`, so change the generator and the fixture together or `--check` fails. The corpus is finite and deterministic: it shows agreement with Rust on these sequences, not routing correctness independent of Rust, and it is not a fuzz campaign.

Embedded builds are no longer checked. The Swift 6.4 IRGen assertion for noncopyable route payloads under Embedded is recorded in the PacketFilter catalog's packet-filter evaluation article.
