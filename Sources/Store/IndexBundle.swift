// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Static composition lets specialization see every index's key and storage type.
@usableFromInline
package protocol IndexBundle: Sendable {
	associatedtype Base: TableDescriptor

	init()

	mutating func insert(
		key: Base.Key,
		value: Base.Value,
		undo: inout StoreUndoLog<Base.Schema>?
	) throws(StoreError)

	mutating func remove(
		value: Base.Value,
		undo: inout StoreUndoLog<Base.Schema>?
	)

	mutating func reindex(
		_ keys: ArraySlice<Base.Key>,
		previous: Base.Rows,
		rows: Base.Rows
	) throws(StoreError)

	func checkConsistent() throws(StoreError)
}
