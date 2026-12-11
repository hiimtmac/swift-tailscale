// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from ts_kv_store at 5dfd5a021c0df79f0337ccb3b8135fc19d9d7e8c.
import Testing

@testable import Store

struct RetainTests {
	@Test("ts_kv_store::raw::test::table_retain_removes_rejected_rows")
	func removesRejectedRows() throws {
		var store = StoreDatabase()
		for key in UInt32(0)..<6 { try store.insert(Counters.self, owner: "owner", key: key, value: UInt64(key) * 10) }
		try store.retain(Counters.self, owner: "owner") { key, _ in key % 2 == 0 }
		#expect(store.read.rows(Counters.self) == [0: 0, 2: 20, 4: 40])
	}

	@Test("ts_kv_store::raw::test::table_retain_mutates_retained_rows")
	func mutatesRetainedRows() throws {
		var store = StoreDatabase()
		try store.insert(Items.self, owner: "owner", key: "a", value: "x")
		try store.insert(Items.self, owner: "owner", key: "b", value: "y")
		try store.retain(Items.self, owner: "owner") { key, value in
			value += "!"; return key == "a"
		}
		#expect(store.read.rows(Items.self) == ["a": "x!"])
	}

	@Test("ts_kv_store::raw::test::table_retain_on_empty_table_does_not_call_f")
	func empty() throws {
		var store = StoreDatabase()
		var called = false
		try store.retain(Items.self, owner: "owner") { _, _ in
			called = true; return true
		}
		#expect(!called)
	}

	@Test("ts_kv_store::raw::test::table_retain_visits_every_row_once")
	func visitsOnce() throws {
		var store = StoreDatabase()
		for key in UInt32(0)..<4 { try store.insert(Counters.self, owner: "owner", key: key, value: 0) }
		var visited: [UInt32] = []
		try store.retain(Counters.self, owner: "owner") { key, _ in
			visited.append(key); return true
		}
		#expect(visited.sorted() == [0, 1, 2, 3])
		#expect(store.read.count(Counters.self) == 4)
	}

	@Test("ts_kv_store::raw::test::with_owner_table_retain")
	func withOwner() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(Items.self, key: "a", value: "alpha")
			try txn.insert(Items.self, key: "b", value: "beta")
			try txn.retain(Items.self) { key, _ in key == "b" }
			try txn.commit()
		}
		#expect(store.read.rows(Items.self) == ["b": "beta"])
	}

	@Test("ts_kv_store::transactions::test::txn_table_retain_removes_rejected_rows")
	func transaction() throws {
		var store = StoreDatabase()
		try store.insert(Items.self, owner: "owner", key: "a", value: "x")
		try store.insert(Items.self, owner: "owner", key: "b", value: "y")
		let before = store.read
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.retain(Items.self) { key, value in
				value += "!"; return key == "a"
			}
			#expect(txn.read.rows(Items.self) == ["a": "x!"])
			#expect(before.rows(Items.self) == ["a": "x", "b": "y"])
			try txn.commit()
		}
		#expect(store.read.rows(Items.self) == ["a": "x!"])
	}

	@Test("ts_kv_store::transactions::test::txn_table_retain_skips_removed_key")
	func skipsRemoved() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(Items.self, key: "a", value: "x")
			try txn.insert(Items.self, key: "b", value: "y")
			try txn.delete(Items.self, key: "b")
			var visited: [String] = []
			try txn.retain(Items.self) { key, _ in
				visited.append(key); return true
			}
			#expect(visited == ["a"])
			#expect(txn.read.get(Items.self, key: "b") == nil)
		}
	}

	@Test("ts_kv_store::transactions::test::txn_table_retain_after_clear_sees_only_new_rows")
	func afterClear() throws {
		var store = StoreDatabase()
		try store.insert(Items.self, owner: "owner", key: "a", value: "x")
		try store.insert(Items.self, owner: "owner", key: "b", value: "y")
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.clear(Items.self)
			try txn.insert(Items.self, key: "c", value: "z")
			try txn.insert(Items.self, key: "d", value: "w")
			var visited: [String] = []
			try txn.retain(Items.self) { key, _ in
				visited.append(key); return key == "c"
			}
			#expect(visited.sorted() == ["c", "d"])
			try txn.commit()
		}
		#expect(store.read.rows(Items.self) == ["c": "z"])
	}

	@Test("ts_kv_store::transactions::test::txn_table_retain_then_insert_removed_key")
	func reinsert() throws {
		var store = StoreDatabase()
		try store.insert(Items.self, owner: "owner", key: "a", value: "x")
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.retain(Items.self) { _, _ in false }
			#expect(txn.read.rows(Items.self).isEmpty)
			try txn.insert(Items.self, key: "a", value: "y")
			try txn.commit()
		}
		#expect(store.read.get(Items.self, key: "a") == "y")
	}

	@Test(
		"ts_kv_store::transactions::test::txn_table_retain_rollback_discards_changes",
		arguments: [StoreRollbackPolicy.adaptive, .snapshot]
	)
	func rollback(policy: StoreRollbackPolicy) throws {
		var store = StoreDatabase()
		try store.insert(Items.self, owner: "owner", key: "a", value: "x")
		try store.insert(Items.self, owner: "owner", key: "b", value: "y")
		try store.transaction(owner: "owner", rollback: policy) { txn throws(StoreError) in
			try txn.retain(Items.self) { key, value in
				value += "!"; return key == "a"
			}
			try txn.rollback()
		}
		#expect(store.read.rows(Items.self) == ["a": "x", "b": "y"])
	}

	@Test("ts_kv_store::transactions::test::txn_table_retain_caught_panic_fails_commit")
	func caughtFailure() throws {
		var store = StoreDatabase()
		try store.insert(Items.self, owner: "owner", key: "a", value: "x")
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			#expect(throws: StoreError.transactionFailed) {
				try txn.retain(Items.self) { _, value throws(StoreError) in
					value += "!"; throw .transactionFailed
				}
			}
			#expect(throws: StoreError.transactionFailed) { try txn.commit() }
		}
		#expect(store.read.get(Items.self, key: "a") == "x")
	}

	@Test("ts_kv_store::index::test::table_retain_updates_index")
	func updatesIndex() throws {
		var store = StoreDatabase()
		try store.insert(Users.self, owner: "owner", key: 1, value: UserRow(name: "Alice"))
		try store.insert(Users.self, owner: "owner", key: 2, value: UserRow(name: "Bob"))
		try store.retain(Users.self, owner: "owner") { key, value in
			value.name += "!"; return key == 1
		}
		try store.read.checkConsistent(UserName.self)
		for name in ["Alice", "Bob", "Bob!"] { #expect(try store.read.get(UserName.self, key: name) == nil) }
		#expect(try store.read.get(UserName.self, key: "Alice!")?.key == 1)
	}

	@Test("ts_kv_store::index::test::table_retain_removed_row_mutated_to_retained_rows_key_keeps_index_entry")
	func removedMutationCannotEraseSurvivor() throws {
		var store = StoreDatabase()
		try store.insert(Users.self, owner: "owner", key: 1, value: UserRow(name: "Alice"))
		try store.insert(Users.self, owner: "owner", key: 2, value: UserRow(name: "Bob"))
		try store.retain(Users.self, owner: "owner") { key, value in
			if key == 1 { value.name = "Bob"; return false }
			return true
		}
		try store.read.checkConsistent(UserName.self)
		#expect(try store.read.get(UserName.self, key: "Alice") == nil)
		#expect(try store.read.get(UserName.self, key: "Bob")?.key == 2)
	}

	@Test("ts_kv_store::index::test::table_retain_non_unique_index_key_rolls_back")
	func collisionRollback() throws {
		var store = StoreDatabase()
		for (key, name) in [(UInt32(1), "Alice"), (2, "Bob"), (3, "Charlie")] {
			try store.insert(Users.self, owner: "owner", key: key, value: UserRow(name: name))
		}
		#expect(throws: StoreError.nonUniqueIndexKey(UserName.name)) {
			try store.retain(Users.self, owner: "owner") { key, value in
				value.name = "Alice"; return key != 3
			}
		}
		#expect(store.read.get(Users.self, key: 2)?.name == "Bob")
		#expect(store.read.get(Users.self, key: 3)?.name == "Charlie")
		#expect(try store.read.get(UserName.self, key: "Charlie")?.key == 3)
	}

	@Test("ts_kv_store::index::test::txn_base_retain_after_clear_keeps_index_consistent")
	func indexAfterClear() throws {
		var store = StoreDatabase()
		try store.insert(Users.self, owner: "owner", key: 1, value: UserRow(name: "Alice"))
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.clear(Users.self)
			try txn.insert(Users.self, key: 2, value: UserRow(name: "Alice"))
			try txn.insert(Users.self, key: 3, value: UserRow(name: "Bob"))
			try txn.retain(Users.self) { key, _ in key == 2 }
			#expect(try txn.read.get(UserName.self, key: "Alice")?.key == 2)
			#expect(try txn.read.get(UserName.self, key: "Bob") == nil)
			try txn.commit()
		}
		try store.read.checkConsistent(UserName.self)
		#expect(try store.read.get(UserName.self, key: "Alice")?.key == 2)
		#expect(try store.read.get(UserName.self, key: "Bob") == nil)
	}

	@Test("ts_kv_store::pub_sub::test::e2e_retain_notifies_removed_and_mutated_keys")
	func notifications() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")
		let subscription = try store.subscribe(NotifiedItems.self, subscriber: subscriber)
		try store.seedItems([1, 2, 3])
		_ = store.takeNotifications()
		try store.retain(NotifiedItems.self, owner: "owner") { key, value in
			if key == 1 { value += "!" }
			return key != 2
		}
		#expect(
			store.notifications(subscription).compactMap { $0.itemEvent() } == [.keyRemove(2), .keyUpsert(1, "v1!")]
		)
	}

	@Test("ts_kv_store::pub_sub::test::e2e_retain_keeping_everything_notifies_nothing")
	func unchangedNotifications() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")
		_ = try store.subscribe(NotifiedItems.self, subscriber: subscriber)
		try store.seedItems([1, 2])
		_ = store.takeNotifications()
		try store.retain(NotifiedItems.self, owner: "owner") { _, _ in true }
		#expect(store.takeNotifications().isEmpty)
	}
}
