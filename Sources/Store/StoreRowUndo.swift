// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

@usableFromInline
struct StoreRowUndo<T: TableDescriptor>: StoreUndo {
	@usableFromInline typealias Schema = T.Schema
	@usableFromInline let key: T.Key
	@usableFromInline let previous: T.Value?

	@inlinable
	init(
		key: T.Key,
		previous: T.Value?
	) {
		self.key = key
		self.previous = previous
	}

	@inlinable
	func apply(to snapshot: inout StoreSnapshot<Schema>) {
		var table = T.take(from: &snapshot.schema)
		table.rows[key] = previous
		T.store(table, in: &snapshot.schema)
	}
}
