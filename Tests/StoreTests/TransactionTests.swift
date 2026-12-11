// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from ts_kv_store at b44db0da2dc2cc4becd58d1337e81267cf426e17.

import Testing

@testable import Store

enum Count: SingletonDescriptor {
	typealias Value = UInt64
	static let owner = "owner"
}

enum Items: TableDescriptor {
	typealias Key = String
	typealias Value = String
	static let owner = "owner"
}

@Suite("ts_kv_store::transactions::test")
struct TransactionTests {
	@Test("begin_transaction_works")
	func beginTransaction() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(Count.self, value: 42)
			#expect(txn.read.get(Count.self) == 42)
		}
		#expect(store.read.get(Count.self) == nil)
	}

	@Test("txn_writes_visible_after_drop")
	func commit() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(Count.self, value: 42)
			try txn.commit()
		}
		#expect(store.read.get(Count.self) == 42)
	}

	@Test("try_begin_transaction_after_rollback_sees_pre_txn")
	func rollback() throws {
		var store = StoreDatabase()
		try store.insert(Count.self, owner: "owner", value: 1)
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(Count.self, value: 2)
		}
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			#expect(txn.read.get(Count.self) == 1)
		}
	}

	@Test("txn_table_writes_visible_after_drop")
	func tableCommit() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(Items.self, key: "k", value: "v")
			try txn.commit()
		}
		#expect(store.read.get(Items.self, key: "k") == "v")
	}
}
