// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from ts_kv_store at dc90642ca6037ac0d14fff19b1ef70ff772f1005.
import Testing

@testable import Store

enum Posts: TableDescriptor {
	typealias Key = UInt32
	typealias Value = [String]
	static let owner = "owner"
}

enum PostTag: IndexDescriptor {
	typealias Base = Posts
	static let name = "Posts by tag"

	static func keys(for value: [String]) -> [String] {
		value
	}
}

@Suite("Store revised index reference")
struct ReconciledIndexTests {
	private func users() throws(StoreError) -> StoreDatabase {
		var store = StoreDatabase()
		try store.insert(Users.self, owner: "owner", key: 1, value: UserRow(name: "Alice"))
		try store.insert(Users.self, owner: "owner", key: 2, value: UserRow(name: "Bob"))
		return store
	}

	@Test("ts_kv_store::index::test::base_insert_overwrite_updates_index")
	func overwrittenIndex() throws {
		var store = StoreDatabase()
		try store.insert(Users.self, owner: "owner", key: 1, value: UserRow(name: "Alice"))
		try store.insert(Users.self, owner: "owner", key: 1, value: UserRow(name: "Bob"))
		try store.read.checkConsistent(UserName.self)
		#expect(try store.read.get(UserName.self, key: "Alice") == nil)
		#expect(try store.read.get(UserName.self, key: "Bob")?.key == 1)
		#expect(try store.read.get(UserName.self, key: "Bob")?.value == UserRow(name: "Bob"))
	}

	@Test("ts_kv_store::index::test::base_with_mut_updates_index")
	func mutatedIndex() throws {
		var store = StoreDatabase()
		try store.insert(Users.self, owner: "owner", key: 1, value: UserRow(name: "Alice"))
		try store.update(Users.self, owner: "owner", key: 1) { $0.name = "Bob" }
		try store.read.checkConsistent(UserName.self)
		#expect(try store.read.get(UserName.self, key: "Alice") == nil)
		#expect(try store.read.get(UserName.self, key: "Bob")?.key == 1)
		#expect(try store.read.get(UserName.self, key: "Bob")?.value == UserRow(name: "Bob"))
	}

	@Test("ts_kv_store::index::test::index_with_values_yields_base_keys_and_values")
	func indexValues() throws {
		let store = try users()
		let rows = try store.read.indexRows(UserName.self).sorted { $0.key < $1.key }
		#expect(rows.map(\.key) == [1, 2])
		#expect(rows.map(\.value) == [UserRow(name: "Alice"), UserRow(name: "Bob")])
	}

	@Test("ts_kv_store::index::test::table_with_values_mut_non_unique_index_key_rolls_back")
	func collidingValues() throws {
		var store = try users()
		#expect(throws: StoreError.nonUniqueIndexKey("Users by name")) {
			try store.updateEach(Users.self, owner: "owner") { _, value in
				value.name = "Alice"
				return true
			}
		}
		#expect(store.read.get(Users.self, key: 2) == UserRow(name: "Bob"))
		#expect(try store.read.get(UserName.self, key: "Bob")?.key == 2)
	}

	@Test("ts_kv_store::index::test::table_with_iter_mut_non_unique_index_key_rolls_back")
	func collidingIterator() throws {
		try collidingValues()
	}

	@Test("ts_kv_store::index::test_transactional_index::txn_remove_already_removed_key_keeps_other_rows_index_entry")
	func repeatedRemoval() throws {
		try reusedIndex(clear: false)
	}

	@Test(
		"ts_kv_store::index::test_transactional_index::txn_remove_absent_key_after_clear_keeps_other_rows_index_entry"
	)
	func clearedRemoval() throws {
		try reusedIndex(clear: true)
	}

	private func reusedIndex(clear: Bool) throws(StoreError) {
		var store = StoreDatabase()
		try store.insert(Users.self, owner: "owner", key: 1, value: UserRow(name: "Alice"))
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			if clear { try txn.clear(Users.self) } else { try txn.delete(Users.self, key: 1) }
			try txn.insert(Users.self, key: 2, value: UserRow(name: "Alice"))
			try txn.delete(Users.self, key: 1)
			#expect(try txn.read.get(UserName.self, key: "Alice")?.key == 2)
			#expect(try txn.read.get(UserName.self, key: "Alice")?.value == UserRow(name: "Alice"))
			try txn.commit()
		}
		#expect(try store.read.get(UserName.self, key: "Alice")?.key == 2)
	}

	@Test("ts_kv_store::index::test_transactional_index::ro_txn_index_keys_yields_index_keys")
	func readIndexKeys() throws {
		let store = try users()
		#expect(try store.read.indexRows(UserName.self).map(\.index).sorted() == ["Alice", "Bob"])
	}

	@Test("ts_kv_store::index::test_transactional_index::txn_index_iter_and_keys_see_pending_changes")
	func pendingIndexRows() throws {
		var store = StoreDatabase()
		try store.insert(Users.self, owner: "owner", key: 1, value: UserRow(name: "Alice"))
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(Users.self, key: 2, value: UserRow(name: "Bob"))
			try txn.delete(Users.self, key: 1)
			try txn.insert(Users.self, key: 3, value: UserRow(name: "Carol"))
			let rows = try txn.read.indexRows(UserName.self).sorted { $0.key < $1.key }
			#expect(rows.map(\.index) == ["Bob", "Carol"])
			#expect(rows.map(\.key) == [2, 3])
			#expect(rows.map(\.value) == [UserRow(name: "Bob"), UserRow(name: "Carol")])
		}
	}

	@Test("ts_kv_store::index::test_transactional_index::txn_index_changes_rolled_back_on_drop")
	func rollbackIndex() throws {
		var store = try users()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(Users.self, key: 3, value: UserRow(name: "Carol"))
			try txn.delete(Users.self, key: 1)
			try txn.update(Users.self, key: 2) { $0.name = "Robert" }
		}
		try store.read.checkConsistent(UserName.self)
		#expect(try store.read.get(UserName.self, key: "Carol") == nil)
		#expect(try store.read.get(UserName.self, key: "Robert") == nil)
		#expect(try store.read.get(UserName.self, key: "Alice")?.key == 1)
		#expect(try store.read.get(UserName.self, key: "Bob")?.key == 2)
	}

	@Test("ts_kv_store::index::test_transactional_index::txn_index_clear_rolled_back_on_drop")
	func rollbackClear() throws {
		var store = try users()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.clear(Users.self)
			try txn.insert(Users.self, key: 3, value: UserRow(name: "Alice"))
		}
		try store.read.checkConsistent(UserName.self)
		#expect(try store.read.indexRows(UserName.self).count == 2)
		#expect(try store.read.get(UserName.self, key: "Alice")?.key == 1)
		#expect(try store.read.get(UserName.self, key: "Bob")?.key == 2)
	}

	@Test("ts_kv_store::index::test_transactional_index::txn_swap_index_keys_with_mut_poisons_index")
	func sequentialSwapPoisons() throws {
		var store = try users()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.update(Users.self, key: 1) { $0.name = "Bob" }
			try txn.update(Users.self, key: 2) { $0.name = "Alice" }
			#expect(throws: StoreError.nonUniqueIndexKey("Users by name")) { try txn.commit() }
		}
		#expect(try store.read.get(UserName.self, key: "Alice")?.key == 1)
		#expect(try store.read.get(UserName.self, key: "Bob")?.key == 2)
	}

	@Test("ts_kv_store::index::test_transactional_index::txn_swap_index_keys_with_iter_mut_succeeds")
	func batchSwapSucceeds() throws {
		var store = try users()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.updateEach(Users.self) { _, row in
				row.name = row.name == "Alice" ? "Bob" : "Alice"
				return true
			}
			try txn.commit()
		}
		try store.read.checkConsistent(UserName.self)
		#expect(try store.read.get(UserName.self, key: "Alice")?.key == 2)
		#expect(try store.read.get(UserName.self, key: "Bob")?.key == 1)
	}

	@Test("ts_kv_store::index::test_poison::txn_poison_healed_by_clear")
	func clearHealsIndex() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(PoisonUsers.self, key: 1, value: PoisonRow(name: "Alice", email: "alice1@x.com"))
			try txn.insert(PoisonUsers.self, key: 2, value: PoisonRow(name: "Alice", email: "alice2@x.com"))
			try txn.clear(PoisonUsers.self)
			try txn.insert(PoisonUsers.self, key: 3, value: PoisonRow(name: "Alice", email: "alice3@x.com"))
			try txn.read.checkConsistent(PoisonName.self)
			try txn.commit()
		}
		#expect(try store.read.get(PoisonName.self, key: "Alice")?.key == 3)
		#expect(try store.read.get(PoisonName.self, key: "Alice")?.value.email == "alice3@x.com")
	}

	@Test("ts_kv_store::index::test_poison::txn_with_mut_caught_panic_fails_commit")
	func caughtRowFailure() throws {
		try caughtFailure(iterate: false)
	}

	@Test("ts_kv_store::index::test_poison::txn_with_iter_mut_caught_panic_fails_commit")
	func caughtIteratorFailure() throws {
		try caughtFailure(iterate: true)
	}

	private func caughtFailure(iterate: Bool) throws(StoreError) {
		var store = StoreDatabase()
		let original = PoisonRow(name: "Alice", email: "alice1@x.com")
		try store.insert(PoisonUsers.self, owner: "owner", key: 1, value: original)
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			#expect(throws: StoreError.transactionFailed) {
				if iterate {
					try txn.updateEach(PoisonUsers.self) { _, row throws(StoreError) in
						row.name = "Zelda"
						throw .transactionFailed
					}
				} else {
					try txn.update(PoisonUsers.self, key: 1) { _ throws(StoreError) in
						throw .transactionFailed
					}
				}
			}
			#expect(throws: StoreError.transactionFailed) { try txn.commit() }
		}
		try store.read.checkConsistent(PoisonName.self)
		#expect(store.read.get(PoisonUsers.self, key: 1) == original)
		#expect(try store.read.get(PoisonName.self, key: "Alice")?.value == original)
		#expect(try store.read.get(PoisonName.self, key: "Zelda") == nil)
	}

	@Test("ts_kv_store::index::test_poison::txn_assert_unique_caught_panic_fails_commit")
	func caughtUniqueFailure() throws {
		var store = StoreDatabase()
		try store.insert(
			AssertingUsers.self,
			owner: "owner",
			key: 1,
			value: PoisonRow(name: "Alice", email: "alice1@x.com")
		)
		let bob = PoisonRow(name: "Bob", email: "bob@x.com")
		try store.insert(AssertingUsers.self, owner: "owner", key: 2, value: bob)
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			#expect(throws: StoreError.nonUniqueIndexKey("AssertingUsers by name")) {
				try txn.insert(AssertingUsers.self, key: 2, value: PoisonRow(name: "Alice", email: "alice2@x.com"))
			}
			#expect(throws: StoreError.transactionFailed) { try txn.commit() }
		}
		#expect(try store.read.get(AssertingName.self, key: "Bob")?.value == bob)
	}

	@Test("ts_kv_store::index::test_computed_index::row_with_no_index_keys_is_not_indexed")
	func emptyKeys() throws {
		var store = StoreDatabase()
		try store.insert(Posts.self, owner: "owner", key: 1, value: [])
		try store.read.checkConsistent(PostTag.self)
		#expect(try store.read.indexRows(PostTag.self).isEmpty)
		#expect(store.read.get(Posts.self, key: 1) == [])
	}

	@Test("ts_kv_store::index::test_computed_index::row_is_indexed_under_each_key")
	func multipleKeys() throws {
		var store = StoreDatabase()
		try store.insert(Posts.self, owner: "owner", key: 1, value: ["a", "b"])
		try store.insert(Posts.self, owner: "owner", key: 2, value: ["c"])
		for key in ["a", "b"] {
			#expect(try store.read.get(PostTag.self, key: key)?.key == 1)
			#expect(try store.read.get(PostTag.self, key: key)?.value == ["a", "b"])
		}
		#expect(try store.read.get(PostTag.self, key: "c")?.key == 2)
		#expect(try store.read.get(PostTag.self, key: "c")?.value == ["c"])
	}

	@Test("ts_kv_store::index::test_computed_index::remove_removes_every_index_key")
	func removeKeys() throws {
		var store = StoreDatabase()
		try store.insert(Posts.self, owner: "owner", key: 1, value: ["a", "b"])
		try store.delete(Posts.self, owner: "owner", key: 1)
		#expect(try store.read.indexRows(PostTag.self).isEmpty)
	}

	@Test("ts_kv_store::index::test_computed_index::with_mut_updates_index_keys")
	func updateKeys() throws {
		var store = StoreDatabase()
		try store.insert(Posts.self, owner: "owner", key: 1, value: ["a", "b"])
		try store.update(Posts.self, owner: "owner", key: 1) { $0 = ["b", "c"] }
		#expect(try store.read.get(PostTag.self, key: "a") == nil)
		for key in ["b", "c"] {
			#expect(try store.read.get(PostTag.self, key: key)?.key == 1)
			#expect(try store.read.get(PostTag.self, key: key)?.value == ["b", "c"])
		}
	}

	@Test("ts_kv_store::index::test_computed_index::rows_sharing_an_index_key_poison_the_index")
	func sharedKeyRollback() throws {
		var store = StoreDatabase()
		try store.insert(Posts.self, owner: "owner", key: 1, value: ["a"])
		#expect(throws: StoreError.nonUniqueIndexKey("Posts by tag")) {
			try store.insert(Posts.self, owner: "owner", key: 2, value: ["b", "a"])
		}
		#expect(store.read.get(Posts.self, key: 2) == nil)
		#expect(try store.read.get(PostTag.self, key: "a")?.key == 1)
	}
}
