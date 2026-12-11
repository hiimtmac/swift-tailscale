// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

@usableFromInline
struct StoreSingletonUndo<S: SingletonDescriptor>: StoreUndo {
	@usableFromInline typealias Schema = S.Schema
	@usableFromInline let previous: S.Value?

	@inlinable
	init(previous: S.Value?) {
		self.previous = previous
	}

	@inlinable
	func apply(to snapshot: inout StoreSnapshot<Schema>) {
		snapshot.schema[keyPath: S.path] = previous
	}
}
