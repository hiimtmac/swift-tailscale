// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

@usableFromInline
package struct IndexPair<First: IndexBundle, Rest: IndexBundle>: IndexBundle where First.Base == Rest.Base {
	@usableFromInline
	package typealias Base = First.Base
	@usableFromInline
	package var first: First
	@usableFromInline
	package var rest: Rest

	@inlinable
	package init() {
		first = First()
		rest = Rest()
	}

	@inlinable
	package mutating func insert(
		key: Base.Key,
		value: Base.Value,
		undo: inout StoreUndoLog<Base.Schema>?
	) throws(StoreError) {
		try first.insert(key: key, value: value, undo: &undo)
		try rest.insert(key: key, value: value, undo: &undo)
	}

	@inlinable
	package mutating func remove(
		value: Base.Value,
		undo: inout StoreUndoLog<Base.Schema>?
	) {
		first.remove(value: value, undo: &undo)
		rest.remove(value: value, undo: &undo)
	}

	@inlinable
	package mutating func reindex(
		_ keys: ArraySlice<Base.Key>,
		previous: Base.Rows,
		rows: Base.Rows
	) throws(StoreError) {
		var failure: StoreError?
		do {
			try first.reindex(keys, previous: previous, rows: rows)
		} catch {
			failure = error
		}
		do {
			try rest.reindex(keys, previous: previous, rows: rows)
		} catch {
			if failure == nil { failure = error }
		}
		if let failure { throw failure }
	}

	@inlinable
	package func checkConsistent() throws(StoreError) {
		try first.checkConsistent()
		try rest.checkConsistent()
	}
}
