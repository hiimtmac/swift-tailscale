// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// An immutable, owned read view. Dictionary storage is shared until a writer changes it.
/// Iterators own this snapshot; they never hold a lock or a reference into a transaction.
@usableFromInline
package struct StoreSnapshot<Schema: StoreSchema>: Sendable {
	@inlinable
	init() {
		schema = Schema()
	}
	@usableFromInline
	var schema: Schema

	@inlinable
	package func get<S: SingletonDescriptor>(_ singleton: S.Type) -> S.Value? where S.Schema == Schema {
		schema[keyPath: S.path]
	}

	@inlinable
	package func with<S: SingletonDescriptor, R>(
		_ singleton: S.Type,
		_ body: (borrowing S.Value) -> R
	) -> R? where S.Schema == Schema {
		guard let value = get(singleton) else { return nil }
		return body(value)
	}

	@inlinable
	func table<T: TableDescriptor>(_ type: T.Type) -> TableStorage<T> where T.Schema == Schema {
		T.load(from: schema)
	}

	@inlinable
	package func get<T: TableDescriptor>(
		_ table: T.Type,
		key: T.Key
	) -> T.Value? where T.Schema == Schema {
		self.table(table).rows[key]
	}

	@inlinable
	package func with<T: TableDescriptor, R>(
		_ table: T.Type,
		key: T.Key,
		_ body: (borrowing T.Value) -> R
	) -> R? where T.Schema == Schema {
		guard let value = get(table, key: key) else { return nil }
		return body(value)
	}

	@inlinable
	package func rows<T: TableDescriptor>(_ table: T.Type) -> [T.Key: T.Value] where T.Schema == Schema {
		self.table(table).rows.dictionary()
	}

	@inlinable
	package func count<T: TableDescriptor>(_ table: T.Type) -> Int where T.Schema == Schema {
		self.table(table).rows.count
	}

	@inlinable
	package func checkConsistent<I: IndexDescriptor>(_ index: I.Type) throws(StoreError) where I.Base.Schema == Schema {
		try indexStorage(index).checkConsistent()
	}

	@inlinable
	func indexStorage<I: IndexDescriptor>(_ index: I.Type) -> IndexStorage<I> where I.Base.Schema == Schema {
		indexStorage(index, in: table(I.Base.self))
	}

	@inlinable
	func indexStorage<I: IndexDescriptor>(
		_ index: I.Type,
		in table: borrowing TableStorage<I.Base>
	) -> IndexStorage<I> where I.Base.Schema == Schema {
		// An index must be declared by its base table. This is a schema programming error.
		I.load(from: table.indexes)
	}

	@inlinable
	package func get<I: IndexDescriptor>(
		_ index: I.Type,
		key: I.Key
	) throws(StoreError) -> (key: I.Base.Key, value: I.Base.Value)? where I.Base.Schema == Schema {
		let table = table(I.Base.self)
		let storage = indexStorage(index, in: table)
		try storage.checkConsistent()
		guard let primary = storage.entries[key] else { return nil }
		return (primary, table.rows[primary]!)
	}

	@inlinable
	package func indexRows<I: IndexDescriptor>(
		_ index: I.Type
	) throws(StoreError) -> [(index: I.Key, key: I.Base.Key, value: I.Base.Value)] where I.Base.Schema == Schema {
		let table = table(I.Base.self)
		let storage = indexStorage(index, in: table)
		try storage.checkConsistent()
		let rows = table.rows
		return storage.entries.map { (index: $0.key, key: $0.value, value: rows[$0.value]!) }
	}

	@inlinable
	package func with<I: IndexDescriptor, R>(
		_ index: I.Type,
		key: I.Key,
		_ body: (I.Base.Key, borrowing I.Base.Value) -> R
	) throws(StoreError) -> R? where I.Base.Schema == Schema {
		guard let row = try get(index, key: key) else { return nil }
		return body(row.key, row.value)
	}
}
