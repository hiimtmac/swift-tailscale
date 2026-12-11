// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from ts_kv_store at 5dfd5a021c0df79f0337ccb3b8135fc19d9d7e8c.
// Rust panic wrappers use the same typed Swift errors as the fallible operations.
import Testing

@testable import Store

struct RefreshFailureTests {
	@Test("ts_kv_store::index::test::table_retain_non_unique_index_key_panics")
	func retainCollision() throws {
		var store = StoreDatabase()
		try store.insert(Users.self, owner: "owner", key: 1, value: UserRow(name: "Alice"))
		try store.insert(Users.self, owner: "owner", key: 2, value: UserRow(name: "Bob"))
		#expect(throws: StoreError.nonUniqueIndexKey(UserName.name)) {
			try store.retain(Users.self, owner: "owner") { _, value in
				value.name = "Alice"
				return true
			}
		}
		#expect(store.read.get(Users.self, key: 2)?.name == "Bob")
	}

	@Test("ts_kv_store::index::test_poison::get_panics_when_poisoned")
	func poisonedGet() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(PoisonUsers.self, key: 1, value: PoisonRow(name: "Alice", email: "alice1@x.com"))
			try txn.insert(PoisonUsers.self, key: 2, value: PoisonRow(name: "Alice", email: "alice2@x.com"))
			#expect(throws: StoreError.nonUniqueIndexKey(PoisonName.name)) {
				try txn.read.get(PoisonName.self, key: "Alice")
			}
		}
	}

	@Test("ts_kv_store::index::test_poison::with_panics_when_poisoned")
	func poisonedWith() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(PoisonUsers.self, key: 1, value: PoisonRow(name: "Alice", email: "alice1@x.com"))
			try txn.insert(PoisonUsers.self, key: 2, value: PoisonRow(name: "Alice", email: "alice2@x.com"))
			#expect(throws: StoreError.nonUniqueIndexKey(PoisonName.name)) {
				try txn.read.with(PoisonName.self, key: "Alice") { _, _ in
					Issue.record("Poisoned index must not invoke its callback")
				}
			}
		}
	}

	@Test("ts_kv_store::raw::test::table_retain_wrong_owner_panics")
	func retainOwner() throws {
		var store = StoreDatabase()
		#if DEBUG
			#expect(throws: StoreError.ownershipViolation) {
				try store.retain(Items.self, owner: "other") { _, _ in true }
			}
		#else
			try store.retain(Items.self, owner: "other") { _, _ in true }
		#endif
	}

	@Test("ts_kv_store::raw::test::default_singleton_delete_wrong_owner_panics")
	func defaultOwner() throws {
		var store = StoreDatabase()
		#if DEBUG
			#expect(throws: StoreError.ownershipViolation) {
				try store.delete(DefaultCount.self, owner: "other")
			}
		#else
			try store.delete(DefaultCount.self, owner: "other")
		#endif
	}
}
