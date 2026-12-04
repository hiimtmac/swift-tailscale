# Declaring a store schema

Describe the singletons, tables and secondary indexes a store holds as concrete Swift types that the compiler can specialize.

## Overview

The store keeps typed application state in memory: *singletons* (at most one value per descriptor), keyed *tables*, and *secondary indexes* that map a value derived from a row back to that row's primary key. A caller does not register these collections at run time. It declares a ``StoreSchema`` struct whose fields hold the storage, and empty descriptor types that name each collection and point at its field with a key path.

Because every table and index has a concrete field type, ordinary reads and writes need no dictionary of boxed tables, type lookup or checked cast. The descriptors are declarations written by the schema's author, not untrusted input. Notifications and the heterogeneous undo log still use safe existentials where payload types differ.

Nothing in the package imports `Store` yet; its tests, benchmarks and compiler probes are its consumers. Store interfaces are `package`-scoped and are not part of the public `Tailscale` product.

## Declare tables and singletons

A schema needs one field per collection, an `init()` and a ``StoreSchema/checkConsistent()`` that checks every table. A table without indexes uses the default ``NoIndexes`` bundle and a `Dictionary` map:

```swift
struct AppSchema: StoreSchema {
    var counters = TableStorage<Counters>()
    var label: Label.Value?
    var retries = Retries.defaultValue

    init() {}

    func checkConsistent() throws(StoreError) {
        try counters.checkConsistent()
    }
}

enum Counters: TableDescriptor {
    typealias Key = Int
    typealias Value = Int
    static let owner = "app"
    static var path: WritableKeyPath<AppSchema, TableStorage<Self>> { \.counters }
}

enum Label: SingletonDescriptor {
    typealias Value = String
    static let owner = "app"
    static var path: WritableKeyPath<AppSchema, String?> { \.label }
}

enum Retries: DefaultSingletonDescriptor {
    typealias Value = Int
    static let owner = "app"
    static let defaultValue = 3
    static var path: WritableKeyPath<AppSchema, Int> { \.retries }
}
```

`KVStore<AppSchema, ContinuousClock>(clock: ContinuousClock())` selects this layout. The same transitions are available without an actor through ``StoreDatabase``, for an owner that is already synchronous.

- A ``SingletonDescriptor`` field is optional; deleting it makes it absent.
- A ``DefaultSingletonDescriptor`` field is nonoptional, and the schema must initialize it to ``DefaultSingletonDescriptor/defaultValue``. Reads always return a value, deleting resets it to the default, and removing returns the prior value and then resets it.
- `owner` is checked on writes in debug builds only, as in Rust. It catches a component writing another component's collection by mistake; it is not an authorization or security boundary.
- `includesNotificationValue` (default `false`) decides whether single-key notifications carry the new value or only the key.

## Add secondary indexes

An ``IndexDescriptor`` names its base table and computes zero, one or several secondary keys from a row with ``IndexDescriptor/keys(for:)``. A ``SingleKeyIndexDescriptor`` supplies ``SingleKeyIndexDescriptor/key(for:)`` instead; index maintenance then receives the scalar through a nonescaping visitor without building an array. Both forms have the same uniqueness and snapshot behavior.

The table selects its bundle through its `Indexes` associated type: one ``IndexStorage``, or an ``IndexPair`` of bundles for several indexes. Each index descriptor's `path` points into that bundle:

```swift
extension Users {
    typealias Indexes = IndexPair<IndexStorage<UsersByEmail>, IndexStorage<UsersByTeam>>
}
extension UsersByEmail {
    static var path: WritableKeyPath<Users.Indexes, IndexStorage<Self>> { \.first }
}
extension UsersByTeam {
    static var path: WritableKeyPath<Users.Indexes, IndexStorage<Self>> { \.rest }
}
```

Maintenance walks the bundle in declaration order. An index's identity is its typed field, so it survives clearing and rebuilding the table.

All writes go through the base table, which updates every declared index in the same transaction. An ``IndexDescriptor`` is not a ``TableDescriptor``, so an attempt to write an index directly does not compile. Index reads return the primary key and the current base row.

A secondary key that two rows produce *poisons* that index for the rest of the transaction: reading it, or committing, throws ``StoreError/nonUniqueIndexKey(_:)``, while other indexes and the base rows stay readable in the draft. An index with ``IndexDescriptor/assertsUnique`` reports the same error at the colliding write, restoring the previous mapping. See <doc:StoreTransactions#Failures-and-index-poison> for how these errors affect commit.

## Choose a map

Rows and index entries default to `Dictionary`. A descriptor can choose `TreeDictionary` from the pinned Swift Collections package through its ``TableDescriptor/Rows`` or ``IndexDescriptor/Entries`` associated type:

```swift
import HashTreeCollections

extension Counters {
    typealias Rows = TreeDictionary<Int, Int>
}
```

The choice is static and per collection; there is no runtime backend switch. Every ``StoreMap`` must have value semantics, start empty and look up and mutate like `Dictionary`.

The tradeoff is copy cost against write cost. When a snapshot outlives a write, `Dictionary` copies its whole buffer on the next mutation, while a tree copies only the changed path and shares unchanged branches. Trees cost more for ordinary writes and make more small allocations, so `Dictionary` stays the default; select a tree for a large table whose old snapshots are routinely retained. ``StoreSnapshot/rows(_:)`` always returns a `Dictionary`, materializing one for a tree-backed table; `get`, `count` and notification processing work on the selected map directly.

## Value semantics

Rows, singletons, maps and the schema itself must have value semantics: changing a copy must never change an earlier snapshot. `Sendable` alone does not promise this. A mutable reference payload with its own synchronization would be `Sendable` and still break the store's snapshots, just as a shallow Rust `Clone` can share interior mutability. Immutable `Sendable` references are fine.

Noncopyable payloads are not supported: a snapshot copies values. Unique resources such as keys, sockets and sessions stay with their owners rather than in state tables. `Equatable` is required only by the mutation callbacks (`update`, `updateEach`, `retain`), which use it to suppress notifications for unchanged values; plain inserts and reads do not need it.

## Compiler boundary

The store is a separate module, but its generic code must still be specialized for each consumer's schema. Without specialization, every row operation goes through generic dispatch and runtime type metadata; measured across the module boundary, concrete storage alone gained little. The declarations therefore follow these rules, which are measured choices rather than style:

- Generic bodies are `@inlinable` or `@usableFromInline`, which publishes them to the consumer's optimizer. That does not force machine-code inlining.
- ``KVStore/transaction(owner:rollback:_:)`` and ``KVStore/snapshot()`` live in an extension so that calls dispatch directly and specialize for an arbitrary downstream schema. The mutable database property and the notification-enqueue helper are `final` for the same reason.
- The transaction entry point is `@inline(never)`: it can still be specialized, but its body does not enlarge the calling async function's frame.
- Generic storage is initialized inside serialized initializers, not through generic property initializers.
- Table descriptors reach their fields through shared serialized key-path accessors that measured as fast as handwritten field accessors with the same allocations. A table is swapped out of the schema before mutation, so the schema does not hold a second reference that would force a copy-on-write.

The module has no list of `@specialized` schemas: it cannot name types its consumers declare.
