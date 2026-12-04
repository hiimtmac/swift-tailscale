// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from ts_kv_store at b44db0da2dc2cc4becd58d1337e81267cf426e17.

import Testing

@testable import Store

enum Words: TableDescriptor {
	typealias Key = UInt32
	typealias Value = [String]
	static let owner = "owner"
}
enum SizedStrings: TableDescriptor {
	typealias Key = String
	typealias Value = String
	static let owner = "owner"
}
enum StringLength: IndexDescriptor {
	typealias Base = SizedStrings
	typealias Key = Int
	static let name = "Foo by len"

	static func keys(for value: String) -> [Int] {
		[value.utf8.count]
	}
}

@Suite("ts_kv_store::schema::test")
struct SchemaTests {
	@Test("single")
	func single() throws {
		var store = StoreDatabase()
		try store.insert(Count.self, owner: "owner", value: 42)
		#expect(store.read.get(Count.self) == 42)
	}

	@Test("table")
	func table() throws {
		var store = StoreDatabase()
		try store.insert(Items.self, owner: "owner", key: "hello", value: "world")
		#expect(store.read.get(Items.self, key: "hello") == "world")
		try store.insert(Words.self, owner: "owner", key: 5, value: ["boo", "bang"])
		#expect(store.read.get(Words.self, key: 5) == ["boo", "bang"])
	}

	@Test("table_with_indexes")
	func indexes() throws {
		var store = StoreDatabase()
		try store.insert(
			AssertingUsers.self,
			owner: "owner",
			key: 5,
			value: PoisonRow(name: "hello", email: "")
		)
		#expect(try store.read.get(AssertingName.self, key: "hello")?.value.name == "hello")
		try store.insert(SizedStrings.self, owner: "owner", key: "foo", value: "hello")
		#expect(try store.read.get(StringLength.self, key: 5)?.key == "foo")
		#expect(try store.read.get(StringLength.self, key: 5)?.value == "hello")
	}
}
