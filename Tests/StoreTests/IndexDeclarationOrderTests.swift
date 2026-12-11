// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Testing

@testable import Store

// Concrete index fields make identity independent of runtime declaration order.
@Suite("Store index declaration ordering")
struct IndexDeclarationOrderTests {
	enum Rows: TableDescriptor {
		typealias Key = Int
		typealias Value = Int
		static let owner = "owner"
	}

	enum First: SingleKeyIndexDescriptor {
		typealias Base = Rows
		typealias Key = Int
		static let name = "first"

		static func key(for value: Int) -> Int {
			value
		}
	}

	enum Second: SingleKeyIndexDescriptor {
		typealias Base = Rows
		typealias Key = Int
		static let name = "second"

		static func key(for value: Int) -> Int {
			value + 100
		}
	}

	@Test
	func clearPreservesIndexIdentities() throws {
		var store = StoreDatabase()
		try store.insert(Rows.self, owner: "owner", key: 1, value: 1)
		for value in 2...4 {
			let previous = store.read
			try store.transaction(owner: "owner") { txn throws(StoreError) in
				try txn.clear(Rows.self)
				try txn.insert(Rows.self, key: value, value: value)
				try txn.commit()
			}
			#expect(try store.read.get(First.self, key: value)?.value == value)
			#expect(try store.read.get(Second.self, key: value + 100)?.value == value)
			#expect(try previous.get(First.self, key: value - 1)?.value == value - 1)
			#expect(try previous.get(Second.self, key: value + 99)?.value == value - 1)
		}
	}
}
