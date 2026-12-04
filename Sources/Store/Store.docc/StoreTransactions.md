# Transactions, snapshots and rollback

Change several collections atomically, read owned snapshots that never change underneath you, and choose how a transaction pays for rollback.

## Overview

A *transaction* groups writes so that readers see either all of them or none. ``KVStore`` is an actor that owns one ``StoreDatabase``; every transaction runs on that actor, so there is a single isolation owner for the mutable state and no lock. A *snapshot* is an immutable copy of the committed state that a reader can keep for as long as it likes.

```swift
let total = try await store.transaction(owner: "app") { transaction in
    try transaction.insert(Counters.self, key: 1, value: 10)
    try transaction.insert(Label.self, value: "ready")
    try transaction.commit()
    return transaction.read.count(Counters.self)
}
let snapshot = await store.snapshot()
```

## The transaction contract

``KVStore/transaction(owner:rollback:_:)`` takes a synchronous `@Sendable` closure that receives `inout` ``StoreTransaction``. Because the closure cannot suspend, no other actor operation can run in the middle and observe half a write. ``StoreTransaction`` is `~Copyable`, so the transaction cannot be duplicated, and the closure's result must be `Copyable` and `Sendable`, so the transaction cannot be returned or escape. Compiler probes check that copying, escaping and suspending are rejected.

- ``StoreTransaction/commit()`` checks every index and *requests* publication. The actor publishes the draft, and then its notifications, only after the closure returns normally.
- Returning without committing, calling ``StoreTransaction/rollback()``, or throwing discards the draft. **Throwing after a commit request still rolls back.**
- A second commit or rollback, or a write after either, throws ``StoreError/transactionFailed``. Reads through `transaction.read` remain available until the closure returns.

Collections can be read and written in any order within one transaction, and everything publishes at the same commit. A loop may read one table, write another, then update its current row. Operations are sequential `inout` mutations; there are no simultaneously borrowed mutable table handles.

## Snapshots

``KVStore/snapshot()`` and `transaction.read` return a ``StoreSnapshot``: an owned, `Sendable` value. It can be held across suspension points and later writes never alter it. Table maps and their iterators own their storage, so an early loop exit needs no unlock protocol and a retained reader never blocks a writer. Abandoning an iterator releases old payloads. A snapshot traversal sees only rows that existed when it began.

The scoped `with` read helpers lend a value as `borrowing` for the duration of a closure. They do not promise to avoid a copy out of the map. Custom `~Escapable` views or lifetime annotations would add no constraint to a value that is already owned, so the store does not define them.

## Bulk updates

``StoreTransaction/updateEach(_:_:)`` visits each current row with an `inout` value; returning `false` stops after that row. ``StoreTransaction/retain(_:_:)`` visits every current row exactly once; returning `false` removes that row and continues.

Both reindex the visited rows together when iteration ends, including after an early stop or a thrown error. They first remove every old secondary key and then insert the new ones. Two rows can therefore swap secondary keys without a false intermediate collision, and a row that `retain` removes cannot erase a survivor's entry with a changed key.

## Removal and defaults

`delete` removes an optional singleton or a table row. `remove` does the same and returns the owned previous value, or `nil` if none was present. The returned value can outlive the transaction, and mutating it cannot change an earlier snapshot or a rolled-back row.

For a ``DefaultSingletonDescriptor``, `delete` resets the value to its default and `remove` returns the prior value before resetting. A reset always records an upsert notification, even when the value already equals the default. An update that changes nothing records nothing, and does not cancel an earlier reset's notification in the same transaction.

## Failures and index poison

A failed store operation marks the whole transaction failed. That includes an error thrown by an `updateEach` or `retain` callback, an ``IndexDescriptor/assertsUnique`` collision and a debug-build owner mismatch. Catching that error inside the closure cannot make commit succeed: commit throws ``StoreError/transactionFailed`` and earlier writes and notifications are discarded. An unrelated error thrown and caught by the caller's own code does not affect the transaction.

An ordinary duplicate secondary key only poisons its index; see <doc:StoreSchemas#Add-secondary-indexes>. Clearing a table resets its indexes, including ordinary poison, as the reference does. It does not reset the failed flag, so a caught `assertsUnique` failure still prevents commit.

## Choose a rollback policy

``StoreRollbackPolicy`` selects how a transaction prepares to undo itself. Both policies have identical atomicity and snapshot semantics; only cost differs.

| Policy | Mechanism | Prefer for |
| --- | --- | --- |
| ``StoreRollbackPolicy/adaptive`` (default) | Moves state into the draft and records exact before-images | Small edits that usually commit |
| ``StoreRollbackPolicy/snapshot`` | Keeps the original state, which copy-on-write then protects | Speculative work likely to roll back, and known bulk edits |

With `.adaptive`, once the database has committed at least once and has no active subscriptions, the transaction takes the state without copying and records an undo entry for each modified row, singleton value, index mapping and index-poison flag. Sixteen records fit in an inline array; overflow goes to a `UniqueArray`. One operation may add several records, for example a row with many index keys, so a single operation can spill past sixteen. Promotion happens only between operations, never while a table is moved out: the next mutation after sixteen records rebuilds the original snapshot by replaying the log in reverse and switches to copy-on-write rollback.

The adaptive path falls back to a snapshot from the start for transactions before the database's first commit and for subscribed transactions, which need the before-state to compute notifications. `clear`, `updateEach` and `retain` also promote before mutating. These fallbacks avoid an unbounded per-row log for bulk work.

The inline log avoids allocation for small edits; it does not make rollback cheaper. Replaying heterogeneous before-images can be slower than restoring a retained snapshot, and large undo payloads can still need existential boxes. Snapshot rollback instead pays for whole-map copies on the first write. A draft snapshot that escapes the closure, and any retained published snapshot, remain valid under both policies.

## Reference behavior

The store ports Rust `ts_kv_store` and `ts_kv_store_tokio` at tailscale-rs `5dfd5a021c0df79f0337ccb3b8135fc19d9d7e8c`; the current reference selection has identical Store sources. There is no Go counterpart. The following are translations of the Rust design into Swift ownership and concurrency, not observable behavior differences, so none has a difference identifier.

| Rust | Swift |
| --- | --- |
| Macro-generated schema and per-collection views; one global `RwLock`; per-value committed and transactional slots with transaction IDs | Caller-declared concrete schema struct; an actor serializes transactions; owned copy-on-write snapshots |
| Transaction shares its lock guard, is neither `Send` nor `Sync`, commits by consuming itself and rolls back on drop | `~Copyable` transaction lent `inout` to a synchronous closure; commit is a request honored when the closure returns |
| Iterators borrow locked state; a mutable iterator's destructor releases its borrow, then rebuilds indexes | Iteration over owned snapshots; `updateEach` and `retain` are callbacks that reindex on exit |
| Simultaneous mutable references to generated fields | Sequential `inout` operations; no unsafe disjoint-storage contracts |
| `assertsUnique` panics; absent rows return a `NotPresent` result | Typed ``StoreError/nonUniqueIndexKey(_:)``; absent rows return `nil` |
| Returning removal requires `Clone` | Uses the existing `Copyable`, value-semantic payload contract |
| Try-lock APIs | Not provided; the actor never blocks a thread |

A failed operation rolls back the whole transaction, matching the reference after its failed-operation rollback change. During cleanup Swift keeps the visited draft indexes consistent, where Rust may leave its failed draft unindexed; neither draft can be published, so the difference is not observable.

Rust removed its index-mutation conveniences before this port but at first still allowed direct raw-index writes and tested them in `index_table_used_directly_supports_with_mut`. This project requires base-table-only mutation, so Swift rejects that operation at compile time (`scripts/ownership/store/MutateIndex.swift`) and inventories the test as a compiler-negative mapping rather than a passing runtime equivalent. The current reference has since removed the raw-index write API and its test; the rejection probe remains active.

## See Also

- ``KVStore/transaction(owner:rollback:_:)``
- ``StoreTransaction/commit()``
- ``StoreTransaction/rollback()``
- ``StoreRollbackPolicy``
- ``KVStore/snapshot()``
- ``StoreSnapshot``
