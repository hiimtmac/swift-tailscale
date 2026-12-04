// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from ts_kv_store at 5dfd5a021c0df79f0337ccb3b8135fc19d9d7e8c.
import Testing

@testable import Store

struct ReturningRemovalTests {
	@Test("ts_kv_store::raw::test::remove_returns_value_and_makes_entry_absent")
	func singleton() throws {
		var store = StoreDatabase()
		#expect(try store.remove(Count.self, owner: "owner") == nil)
		try store.insert(Count.self, owner: "owner", value: 1)
		#expect(try store.remove(Count.self, owner: "owner") == 1)
		#expect(store.read.get(Count.self) == nil)
		#expect(try store.remove(Count.self, owner: "owner") == nil)
	}

	@Test("ts_kv_store::raw::test::table_remove_returns_value")
	func table() throws {
		var store = StoreDatabase()
		#expect(try store.remove(Items.self, owner: "owner", key: "k") == nil)
		try store.insert(Items.self, owner: "owner", key: "k", value: "v")
		#expect(try store.remove(Items.self, owner: "owner", key: "k") == "v")
		#expect(store.read.get(Items.self, key: "k") == nil)
		#expect(try store.remove(Items.self, owner: "owner", key: "k") == nil)
	}

	@Test("ts_kv_store::transactions::test::txn_remove_returns_value")
	func singletonTransaction() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			#expect(try txn.remove(Count.self) == nil)
			try txn.insert(Count.self, value: 1)
			#expect(try txn.remove(Count.self) == 1)
			#expect(txn.read.get(Count.self) == nil)
			#expect(try txn.remove(Count.self) == nil)
		}
	}

	@Test("ts_kv_store::transactions::test::txn_table_remove_returns_value")
	func tableTransaction() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			#expect(try txn.remove(Items.self, key: "k") == nil)
			try txn.insert(Items.self, key: "k", value: "v")
			#expect(try txn.remove(Items.self, key: "k") == "v")
			#expect(txn.read.get(Items.self, key: "k") == nil)
			#expect(try txn.remove(Items.self, key: "k") == nil)
		}
	}

	@Test("ts_kv_store::transactions::test::txn_singleton_remove_committed_value_then_commit_absent")
	func committedSingleton() throws {
		var store = StoreDatabase()
		try store.insert(Count.self, owner: "owner", value: 7)
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			#expect(try txn.remove(Count.self) == 7)
			try txn.commit()
		}
		#expect(store.read.get(Count.self) == nil)
	}

	@Test("ts_kv_store::transactions::test::txn_table_remove_committed_row_then_commit_absent")
	func committedTable() throws {
		var store = StoreDatabase()
		try store.insert(Items.self, owner: "owner", key: "k", value: "v")
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			#expect(try txn.remove(Items.self, key: "k") == "v")
			try txn.commit()
		}
		#expect(store.read.get(Items.self, key: "k") == nil)
	}
}
