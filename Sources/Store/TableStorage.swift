// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Rows and all secondary indexes are concrete values, with no existential table box.
@usableFromInline
package struct TableStorage<T: TableDescriptor>: Sendable {
	@usableFromInline
	var rows: T.Rows
	@usableFromInline
	var indexes: T.Indexes

	@inlinable
	package init() {
		rows = T.Rows()
		indexes = T.Indexes()
	}

	@inlinable
	mutating func insert(
		key: T.Key,
		value: T.Value,
		undo: inout StoreUndoLog<T.Schema>?
	) throws(StoreError) {
		let old = rows.updateValue(value, forKey: key)
		undo?.append(StoreRowUndo<T>(key: key, previous: old))
		if let old { indexes.remove(value: old, undo: &undo) }
		try indexes.insert(key: key, value: value, undo: &undo)
	}

	@inlinable
	mutating func remove(
		key: T.Key,
		undo: inout StoreUndoLog<T.Schema>?
	) {
		guard let value = rows.removeValue(forKey: key) else { return }
		undo?.append(StoreRowUndo<T>(key: key, previous: value))
		indexes.remove(value: value, undo: &undo)
	}

	@inlinable
	mutating func reindex(
		_ keys: ArraySlice<T.Key>,
		previous: T.Rows
	) throws(StoreError) {
		try indexes.reindex(keys, previous: previous, rows: rows)
	}

	@inlinable
	mutating func clear() {
		rows = T.Rows()
		indexes = T.Indexes()
	}

	@inlinable
	package func checkConsistent() throws(StoreError) {
		try indexes.checkConsistent()
	}
}
