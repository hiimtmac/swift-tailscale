// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// A single transaction, borrowed by a synchronous closure. It cannot be copied or returned.
/// Returning without commit, explicitly rolling back, or throwing discards all writes.
@usableFromInline
package struct StoreTransaction<Schema: StoreSchema>: ~Copyable {
	@inlinable
	package var read: StoreSnapshot<Schema> { state }

	@usableFromInline
	var state: StoreSnapshot<Schema>
	@usableFromInline
	var changes: [ObjectIdentifier: any AnyStoreChanges<Schema>]
	@usableFromInline
	let owner: String
	@usableFromInline
	let tracksNotifications: Bool
	@usableFromInline
	var committed = false
	@usableFromInline
	var finished = false
	// A caught operation failure must not permit publishing a partially applied draft.
	// Matches ts_kv_store dc90642's transaction failure flag; ordinary index poison
	// remains separately recoverable by clearing its table.
	@usableFromInline
	var operationFailed = false
	@usableFromInline var undo: StoreUndoLog<Schema>?
	@usableFromInline var rollbackSnapshot: StoreSnapshot<Schema>?

	@inlinable
	init(
		snapshot: consuming StoreSnapshot<Schema>,
		owner: String,
		tracksNotifications: Bool,
		usesUndo: Bool = false
	) {
		state = consume snapshot
		changes = [:]
		self.owner = owner
		self.tracksNotifications = tracksNotifications
		undo = usesUndo ? StoreUndoLog<Schema>() : nil
	}

	@inlinable
	mutating func prepareMutation() {
		// 16: StoreUndoLog's inline capacity; past it, promote to snapshot rollback.
		if let count = undo?.count, count >= 16 { preserveSnapshot() }
	}

	@inlinable
	mutating func preserveSnapshot() {
		guard undo != nil else { return }
		var original = state
		undo?.rollback(&original)
		undo = nil
		rollbackSnapshot = original
	}

	@inlinable
	consuming func finish(rollback: Bool) -> StoreSnapshot<Schema> {
		if rollback {
			if let original = rollbackSnapshot { return original }
			undo?.rollback(&state)
		}
		return state
	}

	@inlinable
	mutating func checkOwner(_ required: String) throws(StoreError) {
		guard !finished else { throw .transactionFailed }
		#if DEBUG
			guard owner == required else {
				operationFailed = true
				throw .ownershipViolation
			}
		#endif
	}

	/// Requests publication when the transaction closure returns successfully.
	/// Throwing later in that closure still discards this draft.
	@inlinable
	package mutating func commit() throws(StoreError) {
		guard !finished else { throw .transactionFailed }
		finished = true
		guard !operationFailed else { throw .transactionFailed }
		try state.schema.checkConsistent()
		committed = true
	}

	@inlinable
	package mutating func rollback() throws(StoreError) {
		guard !finished else { throw .transactionFailed }
		finished = true
	}

	@inlinable
	package mutating func insert<S: SingletonDescriptor>(
		_ singleton: S.Type,
		value: S.Value
	) throws(StoreError) where S.Schema == Schema {
		try checkOwner(S.owner)
		prepareMutation()
		undo?.append(StoreSingletonUndo<S>(previous: state.get(singleton)))
		state.schema[keyPath: S.path] = value
		if tracksNotifications { changes[ObjectIdentifier(singleton)] = SingletonChanges<S>() }
	}

	@inlinable
	package mutating func delete<S: SingletonDescriptor>(_ singleton: S.Type) throws(StoreError)
	where S.Schema == Schema {
		try checkOwner(S.owner)
		prepareMutation()
		undo?.append(StoreSingletonUndo<S>(previous: state.get(singleton)))
		state.schema[keyPath: S.path] = nil
		if tracksNotifications { changes[ObjectIdentifier(singleton)] = SingletonChanges<S>() }
	}

	@discardableResult
	@inlinable
	package mutating func update<S: SingletonDescriptor, R>(
		_ singleton: S.Type,
		_ body: (inout S.Value) throws(StoreError) -> R
	) throws(StoreError) -> R? where S.Value: Equatable, S.Schema == Schema {
		try checkOwner(S.owner)
		guard var value = state.get(singleton) else { return nil }
		let old = value
		let result: R
		do {
			result = try body(&value)
		} catch {
			operationFailed = true
			throw error
		}
		prepareMutation()
		undo?.append(StoreSingletonUndo<S>(previous: state.get(singleton)))
		state.schema[keyPath: S.path] = value
		if tracksNotifications, value != old {
			changes[ObjectIdentifier(singleton)] = SingletonChanges<S>()
		}
		return result
	}

	@inlinable
	package mutating func insert<T: TableDescriptor>(
		_ table: T.Type,
		key: T.Key,
		value: T.Value
	) throws(StoreError) where T.Schema == Schema {
		try checkOwner(T.owner)
		prepareMutation()
		var storage = take(table)
		defer { T.store(storage, in: &state.schema) }
		do {
			try storage.insert(key: key, value: value, undo: &undo)
		} catch {
			operationFailed = true
			throw error
		}
		record(table) { $0.inserted.insert(key) }
	}

	@inlinable
	package mutating func delete<T: TableDescriptor>(
		_ table: T.Type,
		key: T.Key
	) throws(StoreError) where T.Schema == Schema {
		try checkOwner(T.owner)
		prepareMutation()
		var storage = take(table)
		let existed = storage.rows[key] != nil
		storage.remove(key: key, undo: &undo)
		T.store(storage, in: &state.schema)
		if existed {
			record(table) {
				$0.removed.insert(key)
				$0.usedRemoveMask = true
			}
		}
	}

	@inlinable
	package mutating func clear<T: TableDescriptor>(_ table: T.Type) throws(StoreError) where T.Schema == Schema {
		try checkOwner(T.owner)
		prepareMutation()
		preserveSnapshot()
		var storage = take(table)
		storage.clear()
		T.store(storage, in: &state.schema)
		record(table) { $0.cleared = true }
	}

	@discardableResult
	@inlinable
	package mutating func update<T: TableDescriptor, R>(
		_ table: T.Type,
		key: T.Key,
		_ body: (inout T.Value) throws(StoreError) -> R
	) throws(StoreError) -> R? where T.Value: Equatable, T.Schema == Schema {
		try checkOwner(T.owner)
		guard var value = state.get(table, key: key) else { return nil }
		let result: R
		do {
			result = try body(&value)
		} catch {
			operationFailed = true
			throw error
		}
		prepareMutation()
		var storage = take(table)
		defer { T.store(storage, in: &state.schema) }
		do {
			try storage.insert(key: key, value: value, undo: &undo)
		} catch {
			operationFailed = true
			throw error
		}
		record(table) {
			$0.updated.insert(key)
			$0.valuesEqual = { $0 == $1 }
		}
		return result
	}

	/// Returning false stops after the current row. Reindexes all visited rows together on exit.
	@discardableResult
	@inlinable
	package mutating func updateEach<T: TableDescriptor>(
		_ table: T.Type,
		_ body: (T.Key, inout T.Value) throws(StoreError) -> Bool
	) throws(StoreError) -> Int where T.Value: Equatable, T.Schema == Schema {
		try checkOwner(T.owner)
		prepareMutation()
		preserveSnapshot()
		var storage = take(table)
		defer { T.store(storage, in: &state.schema) }
		let previous = storage.rows
		let keys = Array(previous.keys)
		var count = 0
		var failure: StoreError?
		do {
			for key in keys {
				count += 1
				// Retain visited draft mutations for consistent cleanup. A thrown
				// operation marks this whole transaction unpublishable.
				if try !body(key, &storage.rows[key]!) { break }
			}
		} catch {
			operationFailed = true
			failure = error
		}
		let visited = keys.prefix(count)
		do {
			try storage.reindex(visited, previous: previous)
		} catch {
			operationFailed = true
			if failure == nil { failure = error }
		}
		record(table) {
			$0.updated.formUnion(visited)
			$0.valuesEqual = { $0 == $1 }
		}
		if let failure { throw failure }
		return count
	}

	@inlinable
	mutating func take<T: TableDescriptor>(_ table: T.Type) -> TableStorage<T> where T.Schema == Schema {
		// Move the value out before editing, avoiding an extra COW owner in the draft.
		T.take(from: &state.schema)
	}

	@inlinable
	mutating func record<T: TableDescriptor>(
		_ table: T.Type,
		_ body: (inout TableChanges<T>) -> Void
	) where T.Schema == Schema {
		guard tracksNotifications else { return }
		let id = ObjectIdentifier(table)
		var change = changes.removeValue(forKey: id) as? TableChanges<T> ?? TableChanges()
		body(&change)
		changes[id] = change
	}
}
