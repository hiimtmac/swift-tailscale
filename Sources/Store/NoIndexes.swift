// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

@usableFromInline
package struct NoIndexes<T: TableDescriptor>: IndexBundle {
	@usableFromInline
	package typealias Base = T

	@inlinable
	package init() {}

	@inlinable
	package mutating func insert(
		key: T.Key,
		value: T.Value,
		undo: inout StoreUndoLog<T.Schema>?
	) throws(StoreError) {}

	@inlinable
	package mutating func remove(
		value: T.Value,
		undo: inout StoreUndoLog<T.Schema>?
	) {}

	@inlinable
	package mutating func reindex(
		_ keys: ArraySlice<T.Key>,
		previous: T.Rows,
		rows: T.Rows
	) throws(StoreError) {}

	@inlinable
	package func checkConsistent() throws(StoreError) {}
}
