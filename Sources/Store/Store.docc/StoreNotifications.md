# Change notifications

Watch a singleton, a table, one key or the whole store, and receive coalesced descriptions of committed changes.

## Overview

A subscriber learns what changed without polling snapshots. Notifications describe *committed* changes, not each intermediate write: a row inserted and deleted in the same transaction produces nothing, and a rolled-back transaction produces nothing at all. Each subscriber receives batches in commit order.

Delivery uses a bounded `AsyncStream` per subscriber. The store's actor owns the streams and their retry queues, and the caller owns the task that drives timed retries, so the store creates no unstructured task.

## Subscribe

```swift
try await withThrowingDiscardingTaskGroup { group in
    group.addTask { try await store.runNotifications() }
    try await store.withSubscriber(owner: "app") { subscriber, stream in
        _ = try await store.subscribe(Counters.self, subscriber: subscriber, key: 1, notifyCurrent: true)
        for await notification in stream {
            if let event = notification.table(Counters.self) { handle(event) }
        }
    }
    await store.finishNotifications()
}
```

``KVStore/withSubscriber(owner:_:)`` registers a ``Subscriber`` and its stream for the duration of the closure and removes both when it returns, throws or is cancelled. Within it, `subscribe` watches a singleton, a whole table or one table key, and `subscribeGlobal` watches every collection. Each returns a ``Subscription``; `unsubscribe` stops future notifications but does not retract batches already committed.

Registration and any requested initial value happen in the same actor turn, so there is no gap between reading current state and watching for changes. `notifyCurrent` applies to singletons and selected keys; like the reference, a whole-table subscription does not synthesize an initial dump.

``StoreNotification`` carries a type-erased payload that only the original descriptor recovers, through `singleton(_:)` or `table(_:)`.

## Events

| Event | Meaning |
| --- | --- |
| ``SingletonEvent`` `upsert(_:)`, `remove` | The singleton changed or became absent |
| ``TableEvent`` `keyUpsert(_:_:)`, `keyRemove(_:)` | One watched key changed |
| ``TableEvent`` `tableUpsert(_:)`, `tableRemove(_:)` | A set of keys changed in a table subscription |
| ``TableEvent`` `tableClear` | The table was cleared |

A transition from empty to nonempty is reported as `tableUpsert` even for a single key. Single-key and singleton events include the value only when the descriptor sets `includesNotificationValue`; bulk events carry keys.

Coalescing follows the reference:

- A direct `insert` notifies even when the value is unchanged.
- The mutation callbacks (`update`, `updateEach`, `retain`) suppress a final value equal to the original. A singleton that was really written stays dirty even if a later write restores it.
- Rows inserted and deleted within one transaction do not appear.
- Order across keys, collections or subscriptions within one batch is unspecified, as with Rust hash maps.

When notifications are disabled, or no subscription exists when a transaction begins, the transaction skips change bookkeeping entirely. Subscriptions cannot change during the synchronous transaction closure, so this decision is stable. Writes, rollback and index checks are unaffected, and a later subscriber can ask for the current value.

## Backpressure and retries

Each stream buffers ``KVStore/init(clock:channelCapacity:retryInterval:retryLimit:)``'s `channelCapacity` notifications (default 32) with `.bufferingOldest`. When the buffer is full, the newest delivery is refused and stays at the front of that subscriber's ordered retry queue, so a healthy subscriber never waits for a stalled one.

``KVStore/runNotifications()`` retries on the injected clock, by default every 100 milliseconds. A commit can also flush early without spending retry allowance, and every successful send resets the failure count. After ten spaced failures (`retryLimit`), or when the receiver terminates its stream, the subscriber and its queued work are removed.

The stream bound is not a total backlog bound. A slow subscriber that keeps making progress can grow its retry queue without limit, matching the Rust `ts_kv_store_tokio` behavior.

## Shutdown

``KVStore/finishNotifications()``, or cancelling the task running ``KVStore/runNotifications()``, stops the runner through a structured task group, interrupts its clock sleep, finishes every stream and removes all subscriptions. A clock failure surfaces as ``StoreError/clockFailed``. Stopping notifications does not stop writes; a later `withSubscriber` throws ``StoreError/missingNotifier``.

## Reference behavior

The Tokio notifier in `ts_kv_store_tokio` registers subscriptions while holding the store lock and forwards through a notifier trait. Swift registers and removes subscriptions synchronously on the actor and records committed batches. Rust's `has_subscribers` may report a false positive after subscriptions are removed; Swift removes empty subscription metadata precisely. Neither changes which notifications a subscriber receives, so neither has a difference identifier.

## See Also

- ``KVStore/withSubscriber(owner:_:)``
- ``KVStore/runNotifications()``
- ``KVStore/finishNotifications()``
- ``Subscriber``
- ``Subscription``
- ``StoreNotification``
- ``SingletonEvent``
- ``TableEvent``
