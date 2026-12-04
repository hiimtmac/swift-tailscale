// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

extension StoreTransaction {
	/// Mutates each current row once and removes rows for which the predicate returns false.
	/// Indexes are rebuilt together, so keys may move between retained rows.
	@inlinable
	package mutating func retain<T: TableDescriptor>(
		_ table: T.Type,
		_ body: (T.Key, inout T.Value) throws(StoreError) -> Bool
	) throws(StoreError) where T.Value: Equatable, T.Schema == Schema {
		try checkOwner(T.owner)
		prepareMutation()
		preserveSnapshot()
		var storage = take(table)
		defer { T.store(storage, in: &state.schema) }
		let previous = storage.rows
		let keys = Array(previous.keys)
		var removed: Set<T.Key> = []
		var failure: StoreError?
		do {
			for key in keys {
				if try !body(key, &storage.rows[key]!) {
					storage.rows.removeValue(forKey: key)
					removed.insert(key)
				}
			}
		} catch {
			operationFailed = true
			failure = error
		}
		do {
			// Remove the original index entries before inserting surviving values.
			// A rejected row's mutated key must never erase a survivor's entry.
			try storage.reindex(keys[...], previous: previous)
		} catch {
			operationFailed = true
			if failure == nil { failure = error }
		}
		record(table) {
			$0.removed.formUnion(removed)
			$0.usedRemoveMask = $0.usedRemoveMask || !removed.isEmpty
			$0.updated.formUnion(keys)
			$0.valuesEqual = { $0 == $1 }
		}
		if let failure { throw failure }
	}
}

extension StoreDatabase {
	@inlinable
	mutating func retain<T: TableDescriptor>(
		_ table: T.Type,
		owner: String,
		_ body: (T.Key, inout T.Value) throws(StoreError) -> Bool
	) throws(StoreError) where T.Value: Equatable, T.Schema == Schema {
		try transaction(owner: owner) { txn throws(StoreError) in
			try txn.retain(table, body)
			try txn.commit()
		}
	}
}
