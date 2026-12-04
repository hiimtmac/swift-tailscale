# Reference coverage and validation

Map every Rust store test to a Swift test, and run the checks that keep the port and its ownership rules honest.

## Overview

The store is a port of Rust `ts_kv_store` and `ts_kv_store_tokio`, selected at tailscale-rs `5dfd5a021c0df79f0337ccb3b8135fc19d9d7e8c`. tailscale-rs v0.7.1 has identical Store sources. Ported sources and tests keep the reference's BSD-3-Clause notice. Because the store is in-memory and has no wire format or network behavior, it has no fuzz target or peer interoperability test; the evidence is the ported test suite, a matched Rust reference and compiler probes.

## Coverage inventory

`Validation/References/Upstream/store-tests-current.tsv` maps every current Rust test declaration and runnable Rustdoc example to the Swift file that ports it. `Validation/References/Upstream/store-tests.tsv` keeps the original `b44db0da` inventory and its historical aliases; declarations removed upstream keep their aliases rather than being resurrected as obsolete APIs. `scripts/checks/check-store-coverage.py` checks both against the pinned upstream trees and the active Swift test display names. It catches missing or duplicate mappings, not semantic differences between test bodies; review and the tests themselves provide that.

The current selection has 429 unit declarations, four runnable Rustdoc aliases and six ignored Rustdoc syntax fences, which are inventoried but not executed. Upstream's `no_run` schema examples are strengthened with Swift runtime checks, including non-`Equatable` and heterogeneous values. No Store test is disabled.

Adaptations recorded in the inventory:

- Rust's private `CollectEvents` enum is tested through production aggregation.
- Lock-held subscription registration becomes synchronous actor-owned registration and removal.
- Precise removal of empty subscription metadata replaces Rust's permitted false-positive `has_subscribers`.
- Notifier trait forwarding becomes recorded committed batches.
- Expected panics become typed errors.
- Internal-storage tests check the same values, visibility and rollback with copy-on-write, not Rust's physical two-slot layout.
- Three transaction tests become actor and snapshot isolation adaptations.
- The surviving raw-index-write test of the original selection maps to the compiler-negative probe described in <doc:StoreTransactions#Reference-behavior>.
- The Tokio notifier tests run with a two-element stream and an injected manual clock.

Additional Swift regressions cover raw and transactional secondary-key swaps during mutable iteration, cleanup after a throwing mutation, and a caught mutation failure, which must fail commit and leave the published rows unchanged. The standalone Rust reference runs the same iterator inputs against the pinned implementation.

## Validation

Run each command serially inside the repository's bounded resource scope:

```sh
make reference-check
python3 scripts/checks/check-ownership.py store
python3 scripts/checks/check-store-coverage.py
```

- `make reference-check` (`scripts/references/reference-check.sh`) runs, among the other reference checks, the coverage check, the pinned Rust unit tests with one thread, `rustfmt` on `Benchmarks/RustReference/standalone/store_reference.rs`, and that standalone reference's `--iterator-checks`.
- `check-ownership.py store` compiles `scripts/ownership/store/Valid.swift` at `-Onone` and `-O` and requires each negative probe in `scripts/ownership/store/` to fail with the expected diagnostic: copying, escaping or suspending in a transaction, mutating an index, mutating or replacing a snapshot, reaching internal schema storage, and using a descriptor from another schema.
- `make ci` runs the ownership probes and the coverage check (`make checks`), and lints `scripts/store` with strict formatting (`make lint`).

Store changes also need the package's full debug test run plus Store-scoped release, ASan and TSan runs; the existing BasicContainers-only TSan compilation exception applies.

Benchmarks use `scripts/benchmarks/bench.py run store NEW_UNUSED_NAME`, which runs the matched Rust workloads with checksum and allocation positive controls and applies the shared 5% time and zero-additional-allocation guards.
