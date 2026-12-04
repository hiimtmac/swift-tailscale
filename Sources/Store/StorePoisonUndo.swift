// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

@usableFromInline
struct StorePoisonUndo<I: IndexDescriptor>: StoreUndo {
	@usableFromInline typealias Schema = I.Base.Schema

	@inlinable
	init() {}

	@inlinable
	func apply(to snapshot: inout StoreSnapshot<Schema>) {
		var table = I.Base.take(from: &snapshot.schema)
		table.indexes[keyPath: I.path].poisoned = false
		I.Base.store(table, in: &snapshot.schema)
	}
}
