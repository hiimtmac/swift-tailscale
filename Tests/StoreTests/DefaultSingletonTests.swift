// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from ts_kv_store at 5dfd5a021c0df79f0337ccb3b8135fc19d9d7e8c.
import Testing

@testable import Store

enum DefaultCount: DefaultSingletonDescriptor {
	typealias Value = UInt64
	static let owner = "owner"
	static let includesNotificationValue = true
	static var defaultValue: UInt64 { 0 }
	static var path: WritableKeyPath<TestSchema, UInt64> { \.defaultCount }
}

enum QuietDefaultCount: DefaultSingletonDescriptor {
	typealias Value = UInt64
	static let owner = "owner"
	static var defaultValue: UInt64 { 0 }
	static var path: WritableKeyPath<TestSchema, UInt64> { \.quietDefaultCount }
}

struct DefaultSingletonTests {
	@Test("ts_kv_store::raw::test::default_singleton_starts_with_default")
	func startsWithDefault() {
		let store = StoreDatabase()
		#expect(store.read.get(DefaultCount.self) == 0)
		#expect(store.read.with(DefaultCount.self) { $0 + 1 } == 1)
	}

	@Test("ts_kv_store::raw::test::default_singleton_round_trip")
	func roundTrip() throws {
		var store = StoreDatabase()
		try store.insert(DefaultCount.self, owner: "owner", value: 5)
		#expect(store.read.get(DefaultCount.self) == 5)
		#expect(store.read.with(DefaultCount.self) { $0 * 2 } == 10)
		try store.update(DefaultCount.self, owner: "owner") { $0 += 1 }
		#expect(store.read.get(DefaultCount.self) == 6)
		try store.delete(DefaultCount.self, owner: "owner")
		#expect(store.read.get(DefaultCount.self) == 0)
		try store.insert(DefaultCount.self, owner: "owner", value: 7)
		#expect(try store.remove(DefaultCount.self, owner: "owner") == 7)
		#expect(store.read.get(DefaultCount.self) == 0)
		#expect(try store.remove(DefaultCount.self, owner: "owner") == 0)
	}

	@Test("ts_kv_store::raw::test::default_singleton_with_mut_after_delete")
	func updateAfterDelete() throws {
		var store = StoreDatabase()
		try store.insert(DefaultCount.self, owner: "owner", value: 5)
		try store.delete(DefaultCount.self, owner: "owner")
		try store.update(DefaultCount.self, owner: "owner") { $0 += 1 }
		#expect(store.read.get(DefaultCount.self) == 1)
	}

	@Test("ts_kv_store::raw::test::with_owner_default_singleton_round_trip")
	func withOwner() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			#expect(txn.read.get(DefaultCount.self) == 0)
			try txn.insert(DefaultCount.self, value: 5)
			#expect(txn.read.with(DefaultCount.self) { $0 * 2 } == 10)
			try txn.update(DefaultCount.self) { $0 += 1 }
			#expect(try txn.remove(DefaultCount.self) == 6)
			#expect(txn.read.get(DefaultCount.self) == 0)
			try txn.commit()
		}
	}

	@Test("ts_kv_store::transactions::test::txn_default_singleton_delete_then_commit_is_default")
	func deleteCommit() throws {
		var store = StoreDatabase()
		try store.insert(DefaultCount.self, owner: "owner", value: 7)
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.delete(DefaultCount.self)
			#expect(txn.read.get(DefaultCount.self) == 0)
			try txn.commit()
		}
		#expect(store.read.get(DefaultCount.self) == 0)
	}

	@Test("ts_kv_store::transactions::test::txn_default_singleton_remove_then_commit_is_default")
	func removeCommit() throws {
		var store = StoreDatabase()
		try store.insert(DefaultCount.self, owner: "owner", value: 7)
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			#expect(try txn.remove(DefaultCount.self) == 7)
			try txn.commit()
		}
		#expect(store.read.get(DefaultCount.self) == 0)
	}

	@Test(
		"ts_kv_store::transactions::test::txn_default_singleton_delete_rolled_back_on_drop",
		arguments: [StoreRollbackPolicy.adaptive, .snapshot]
	)
	func deleteRollback(policy: StoreRollbackPolicy) throws {
		var store = StoreDatabase()
		try store.insert(DefaultCount.self, owner: "owner", value: 7)
		try store.transaction(owner: "owner", rollback: policy) { txn throws(StoreError) in
			try txn.delete(DefaultCount.self)
		}
		#expect(store.read.get(DefaultCount.self) == 7)
	}

	@Test(
		"ts_kv_store::transactions::test::txn_default_singleton_insert_rolled_back_on_drop",
		arguments: [StoreRollbackPolicy.adaptive, .snapshot]
	)
	func insertRollback(policy: StoreRollbackPolicy) throws {
		var store = StoreDatabase()
		// A prior empty commit also exercises the adaptive undo path.
		try store.transaction(owner: "owner") { txn throws(StoreError) in try txn.commit() }
		try store.transaction(owner: "owner", rollback: policy) { txn throws(StoreError) in
			try txn.insert(DefaultCount.self, value: 7)
			try txn.update(DefaultCount.self) { $0 += 1 }
			#expect(txn.read.get(DefaultCount.self) == 8)
		}
		#expect(store.read.get(DefaultCount.self) == 0)
	}

	@Test("ts_kv_store::transactions::test::txn_default_singleton_delete_then_insert_then_commit")
	func deleteInsert() throws {
		var store = StoreDatabase()
		try store.insert(DefaultCount.self, owner: "owner", value: 7)
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.delete(DefaultCount.self)
			try txn.insert(DefaultCount.self, value: 8)
			try txn.commit()
		}
		#expect(store.read.get(DefaultCount.self) == 8)
	}

	@Test("ts_kv_store::transactions::test::ro_txn_default_singleton_reads_value")
	func readSnapshot() throws {
		var store = StoreDatabase()
		let before = store.read
		#expect(before.get(DefaultCount.self) == 0)
		try store.insert(DefaultCount.self, owner: "owner", value: 7)
		let after = store.read
		#expect(after.get(DefaultCount.self) == 7)
		#expect(after.with(DefaultCount.self) { $0 + 1 } == 8)
		#expect(before.get(DefaultCount.self) == 0)
	}
}
