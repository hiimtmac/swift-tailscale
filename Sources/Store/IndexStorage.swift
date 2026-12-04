// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

@usableFromInline
package struct IndexStorage<I: IndexDescriptor>: IndexBundle {
	@inlinable
	package init() {
		entries = I.Entries()
		poisoned = false
	}
	@usableFromInline
	package typealias Base = I.Base
	@usableFromInline
	var entries: I.Entries
	// Like Rust, a collision poisons this index for the rest of the transaction.
	@usableFromInline
	var poisoned: Bool

	@inlinable
	package mutating func insert(
		key: Base.Key,
		value: Base.Value,
		undo: inout StoreUndoLog<Base.Schema>?
	) throws(StoreError) {
		try I.forEachKey(for: value) { indexKey throws(StoreError) in
			let previous = entries.updateValue(key, forKey: indexKey)
			undo?.append(StoreIndexUndo<I>(key: indexKey, previous: previous))
			if let previous {
				if !poisoned { undo?.append(StorePoisonUndo<I>()) }
				poisoned = true
				if I.assertsUnique {
					// Match the original failed-insert draft: preserve the previous
					// mapping while retaining poison and propagating the assertion.
					entries.updateValue(previous, forKey: indexKey)
					throw .nonUniqueIndexKey(I.name)
				}
			}
		}
	}

	@inlinable
	package mutating func remove(
		value: Base.Value,
		undo: inout StoreUndoLog<Base.Schema>?
	) {
		I.forEachKey(for: value) { key in
			let previous = entries.removeValue(forKey: key)
			undo?.append(StoreIndexUndo<I>(key: key, previous: previous))
		}
	}

	@inlinable
	package func checkConsistent() throws(StoreError) {
		if poisoned { throw .nonUniqueIndexKey(I.name) }
	}
}

extension IndexStorage {
	@inlinable
	package mutating func reindex(
		_ keys: ArraySlice<Base.Key>,
		previous: Base.Rows,
		rows: Base.Rows
	) throws(StoreError) {
		var undo: StoreUndoLog<Base.Schema>?
		for key in keys { remove(value: previous[key]!, undo: &undo) }
		var failure: StoreError?
		for key in keys {
			do {
				if let value = rows[key] { try insert(key: key, value: value, undo: &undo) }
			} catch {
				if failure == nil { failure = error }
			}
		}
		if let failure { throw failure }
	}
}
