// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

@usableFromInline
struct StoreIndexUndo<I: IndexDescriptor>: StoreUndo {
	@usableFromInline typealias Schema = I.Base.Schema
	@usableFromInline let key: I.Key
	@usableFromInline let previous: I.Base.Key?

	@inlinable
	init(
		key: I.Key,
		previous: I.Base.Key?
	) {
		self.key = key
		self.previous = previous
	}

	@inlinable
	func apply(to snapshot: inout StoreSnapshot<Schema>) {
		var table = I.Base.take(from: &snapshot.schema)
		table.indexes[keyPath: I.path].entries[key] = previous
		I.Base.store(table, in: &snapshot.schema)
	}
}
