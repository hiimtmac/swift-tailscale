// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Descriptors are empty types, so two collections with identical value types stay distinct.
/// Values must have value semantics: mutation of a copy must not change the original.
@usableFromInline
package protocol SingletonIdentity: Sendable {
	associatedtype Schema: StoreSchema
	associatedtype Value: Sendable
	static var owner: String { get }
	static var includesNotificationValue: Bool { get }
}

/// Optional singletons become absent when deleted.
@usableFromInline
package protocol SingletonDescriptor: SingletonIdentity {
	// Keep inference local to the key-path requirement on this refined protocol.
	associatedtype Schema
	associatedtype Value
	static var path: WritableKeyPath<Schema, Value?> { get }
}

/// The schema initializes this field to defaultValue; deletion resets it to that value.
@usableFromInline
package protocol DefaultSingletonDescriptor: SingletonIdentity {
	// Keep inference local to the key-path requirement on this refined protocol.
	associatedtype Schema
	associatedtype Value
	static var path: WritableKeyPath<Schema, Value> { get }
	static var defaultValue: Value { get }
}

extension SingletonIdentity {
	@inlinable
	package static var includesNotificationValue: Bool { false }
}

/// Only base-table descriptors conform to this protocol. Index descriptors cannot be mutated.
@usableFromInline
package protocol TableDescriptor: Sendable {
	associatedtype Schema: StoreSchema
	associatedtype Rows: StoreMap<Key, Value> & Sendable = [Key: Value]
	associatedtype Indexes: IndexBundle = NoIndexes<Self> where Indexes.Base == Self
	static var path: WritableKeyPath<Schema, TableStorage<Self>> { get }
	associatedtype Key: Hashable & Sendable
	associatedtype Value: Sendable
	static var owner: String { get }
	static var includesNotificationValue: Bool { get }
}

// Serialized key-path access matches handwritten field access in the consumer
// benchmarks while keeping each schema declaration small. The boundary is
// described in `Sources/Store/Store.docc/StoreSchemas.md`.
extension TableDescriptor {
	@inlinable
	static func load(from schema: borrowing Schema) -> TableStorage<Self> {
		// swiftformat:disable:next redundantParens
		(copy schema)[keyPath: path]
	}

	@inlinable
	static func take(from schema: inout Schema) -> TableStorage<Self> {
		var value = TableStorage<Self>()
		swap(&value, &schema[keyPath: path])
		return value
	}

	@inlinable
	static func store(
		_ value: consuming TableStorage<Self>,
		in schema: inout Schema
	) {
		schema[keyPath: path] = value
	}

	@inlinable
	package static var includesNotificationValue: Bool { false }
}

@usableFromInline
package protocol IndexDescriptor: Sendable {
	associatedtype Entries: StoreMap<Key, Base.Key> & Sendable = [Key: Base.Key]
	static var path: WritableKeyPath<Base.Indexes, IndexStorage<Self>> { get }
	associatedtype Base: TableDescriptor
	associatedtype Key: Hashable & Sendable
	static var name: String { get }

	/// A row may have several index keys (for example, a peer's addresses).
	static func keys(for value: Base.Value) -> [Key]

	/// Visit keys without requiring single-key descriptors to allocate an array.
	static func forEachKey<E: Error>(
		for value: Base.Value,
		_ body: (Key) throws(E) -> Void
	) throws(E)

	static var assertsUnique: Bool { get }
}

extension IndexDescriptor {
	@inlinable
	static func load(from indexes: borrowing Base.Indexes) -> IndexStorage<Self> {
		// swiftformat:disable:next redundantParens
		(copy indexes)[keyPath: path]
	}

	@inlinable
	package static func forEachKey<E: Error>(
		for value: Base.Value,
		_ body: (Key) throws(E) -> Void
	) throws(E) {
		for key in keys(for: value) { try body(key) }
	}

	@inlinable
	package static var assertsUnique: Bool { false }
}

/// A scalar index can pass its key straight to the mutation callback.
/// This avoids a temporary array without generic collection iteration overhead.
/// The measured CollectionOfOne trial was slower.
@usableFromInline
package protocol SingleKeyIndexDescriptor: IndexDescriptor {
	static func key(for value: Base.Value) -> Key
}

extension SingleKeyIndexDescriptor {
	@inlinable
	package static func keys(for value: Base.Value) -> [Key] {
		[key(for: value)]
	}

	@inlinable
	package static func forEachKey<E: Error>(
		for value: Base.Value,
		_ body: (Key) throws(E) -> Void
	) throws(E) {
		try body(key(for: value))
	}
}
