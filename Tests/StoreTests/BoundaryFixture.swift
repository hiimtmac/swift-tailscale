// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Store
// A schema owned by a separate consumer module exercises the generic library boundary.

struct BoundarySchema: StoreSchema {
	var storerows = TableStorage<BoundaryStoreRows>()

	var plainstorerows = TableStorage<BoundaryPlainStoreRows>()

	init() {}

	func checkConsistent() throws(StoreError) {
		try storerows.checkConsistent()
		try plainstorerows.checkConsistent()
	}
}

struct BoundaryStoreRow: Sendable, Equatable {
	var secondary: Int

	var value: Int

	init(
		secondary: Int,
		value: Int
	) { self.secondary = secondary; self.value = value }
}

enum BoundaryStoreRows: TableDescriptor {
	typealias Indexes = IndexStorage<BoundaryStoreSecondary>

	static var path: WritableKeyPath<BoundarySchema, TableStorage<Self>> { \.storerows }

	typealias Key = Int

	typealias Value = BoundaryStoreRow

	static let owner = "benchmark"
}

enum BoundaryStoreSecondary: SingleKeyIndexDescriptor {
	static var path: WritableKeyPath<Base.Indexes, IndexStorage<Self>> { \.self }

	typealias Key = Int

	typealias Base = BoundaryStoreRows

	static let name = "secondary"

	static func key(for value: BoundaryStoreRow) -> Int {
		value.secondary
	}
}

enum BoundaryPlainStoreRows: TableDescriptor {
	typealias Indexes = NoIndexes<Self>

	static var path: WritableKeyPath<BoundarySchema, TableStorage<Self>> { \.plainstorerows }

	typealias Key = Int

	typealias Value = BoundaryStoreRow

	static let owner = "benchmark"
}
