// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from ts_kv_store at b44db0da2dc2cc4becd58d1337e81267cf426e17.

import Testing

@testable import Store

struct IndexTests {
	@Test("ts_kv_store::index::test::index_get_returns_none_when_absent")
	func index_get_returns_none_when_absent() throws {
		let store = StoreDatabase()
		#expect(try store.read.get(UserName.self, key: "Alice") == nil)
	}

	@Test("ts_kv_store::index::test::index_get_returns_value_after_base_insert")
	func index_get_returns_value_after_base_insert() throws {
		var store = StoreDatabase()
		try store.insert(Users.self, owner: "owner", key: 1, value: UserRow(name: "Alice"))
		#expect(try store.read.get(UserName.self, key: "Alice")?.key == 1)
		#expect(try store.read.get(UserName.self, key: "Alice")?.value == UserRow(name: "Alice"))
	}

	@Test("ts_kv_store::index::test::index_with_returns_none_and_does_not_call_f_when_absent")
	func index_with_returns_none_and_does_not_call_f_when_absent() throws {
		let store = StoreDatabase()
		var called = false
		let result: Void? = try store.read.with(UserName.self, key: "Alice") { _, _ in called = true }
		#expect(result == nil)
		#expect(!called)
	}

	@Test("ts_kv_store::index::test::index_with_returns_result_of_f")
	func index_with_returns_result_of_f() throws {
		var store = StoreDatabase()
		try store.insert(Users.self, owner: "owner", key: 1, value: UserRow(name: "Alice"))
		let length = try store.read.with(UserName.self, key: "Alice") { key, value in
			#expect(key == 1)
			return value.name.count
		}
		#expect(length == 5)
	}

	@Test("ts_kv_store::index::test::base_insert_is_visible_via_index")
	func base_insert_is_visible_via_index() throws {
		var store = StoreDatabase()
		try store.insert(Users.self, owner: "owner", key: 1, value: UserRow(name: "Alice"))
		#expect(try store.read.get(UserName.self, key: "Alice")?.key == 1)
		#expect(try store.read.get(UserName.self, key: "Alice")?.value == UserRow(name: "Alice"))
	}

	@Test("ts_kv_store::index::test::base_remove_makes_index_absent")
	func base_remove_makes_index_absent() throws {
		var store = StoreDatabase()
		try store.insert(Users.self, owner: "owner", key: 1, value: UserRow(name: "Alice"))
		try store.delete(Users.self, owner: "owner", key: 1)
		#expect(try store.read.get(UserName.self, key: "Alice") == nil)
	}

	@Test("ts_kv_store::index::test::index_iter_empty_on_fresh_store")
	func index_iter_empty_on_fresh_store() throws {
		let store = StoreDatabase()
		#expect(try store.read.indexRows(UserName.self).isEmpty)
	}

	@Test("ts_kv_store::index::test::index_iter_yields_index_key_and_base_value")
	func index_iter_yields_index_key_and_base_value() throws {
		var store = StoreDatabase()
		try store.insert(Users.self, owner: "owner", key: 1, value: UserRow(name: "Alice"))

		let rows = try store.read.indexRows(UserName.self).sorted { $0.index < $1.index }
		#expect(rows.map { $0.index } == ["Alice"])
		#expect(rows.map { $0.key } == [1])
		#expect(rows.map { $0.value } == [UserRow(name: "Alice")])
	}

	@Test("ts_kv_store::index::test::index_iter_yields_all_rows")
	func index_iter_yields_all_rows() throws {
		var store = StoreDatabase()
		try store.insert(Users.self, owner: "owner", key: 1, value: UserRow(name: "Alice"))
		try store.insert(Users.self, owner: "owner", key: 2, value: UserRow(name: "Bob"))
		let rows = try store.read.indexRows(UserName.self).sorted { $0.index < $1.index }
		#expect(rows.map { $0.index } == ["Alice", "Bob"])
		#expect(rows.map { $0.key } == [1, 2])
		#expect(rows.map { $0.value } == [UserRow(name: "Alice"), UserRow(name: "Bob")])
	}

	@Test("ts_kv_store::index::test::index_iter_keys_cloned_empty")
	func index_iter_keys_cloned_empty() throws {
		let store = StoreDatabase()
		#expect(try store.read.indexRows(UserName.self).isEmpty)
	}

	@Test("ts_kv_store::index::test::index_iter_keys_cloned_yields_index_keys")
	func index_iter_keys_cloned_yields_index_keys() throws {
		var store = StoreDatabase()
		try store.insert(Users.self, owner: "owner", key: 1, value: UserRow(name: "Alice"))
		try store.insert(Users.self, owner: "owner", key: 2, value: UserRow(name: "Bob"))
		let rows = try store.read.indexRows(UserName.self).sorted { $0.index < $1.index }
		#expect(rows.map { $0.index } == ["Alice", "Bob"])
		#expect(rows.map { $0.key } == [1, 2])
		#expect(rows.map { $0.value } == [UserRow(name: "Alice"), UserRow(name: "Bob")])
	}

	@Test("ts_kv_store::index::test::index_iter_values_cloned_empty")
	func index_iter_values_cloned_empty() throws {
		let store = StoreDatabase()
		#expect(try store.read.indexRows(UserName.self).isEmpty)
	}

	@Test("ts_kv_store::index::test::index_iter_values_cloned_yields_base_values")
	func index_iter_values_cloned_yields_base_values() throws {
		var store = StoreDatabase()
		try store.insert(Users.self, owner: "owner", key: 1, value: UserRow(name: "Alice"))
		try store.insert(Users.self, owner: "owner", key: 2, value: UserRow(name: "Bob"))
		let rows = try store.read.indexRows(UserName.self).sorted { $0.index < $1.index }
		#expect(rows.map { $0.index } == ["Alice", "Bob"])
		#expect(rows.map { $0.key } == [1, 2])
		#expect(rows.map { $0.value } == [UserRow(name: "Alice"), UserRow(name: "Bob")])
	}

	@Test("ts_kv_store::index::test::index_for_each_empty_calls_closure_zero_times")
	func index_for_each_empty_calls_closure_zero_times() throws {
		let store = StoreDatabase()
		var count = 0
		for _ in try store.read.indexRows(UserName.self) { count += 1 }
		#expect(count == 0)
	}

	@Test("ts_kv_store::index::test::index_for_each_yields_index_key_and_base_value")
	func index_for_each_yields_index_key_and_base_value() throws {
		var store = StoreDatabase()
		try store.insert(Users.self, owner: "owner", key: 1, value: UserRow(name: "Alice"))

		let rows = try store.read.indexRows(UserName.self).sorted { $0.index < $1.index }
		#expect(rows.map { $0.index } == ["Alice"])
		#expect(rows.map { $0.key } == [1])
		#expect(rows.map { $0.value } == [UserRow(name: "Alice")])
	}

	@Test("ts_kv_store::index::test::index_for_each_yields_all_rows")
	func index_for_each_yields_all_rows() throws {
		var store = StoreDatabase()
		try store.insert(Users.self, owner: "owner", key: 1, value: UserRow(name: "Alice"))
		try store.insert(Users.self, owner: "owner", key: 2, value: UserRow(name: "Bob"))
		let rows = try store.read.indexRows(UserName.self).sorted { $0.index < $1.index }
		#expect(rows.map { $0.index } == ["Alice", "Bob"])
		#expect(rows.map { $0.key } == [1, 2])
		#expect(rows.map { $0.value } == [UserRow(name: "Alice"), UserRow(name: "Bob")])
	}

	@Test("ts_kv_store::index::test::table_with_iter_mut_updates_index")
	func table_with_iter_mut_updates_index() throws {
		var store = StoreDatabase()
		try store.insert(Users.self, owner: "owner", key: 1, value: UserRow(name: "Alice"))
		try store.updateEach(Users.self, owner: "owner") { _, value in
			value.name = "Charlie"
			return false
		}
		#expect(try store.read.get(UserName.self, key: "Alice") == nil)
		#expect(try store.read.get(UserName.self, key: "Charlie")?.key == 1)
		#expect(try store.read.get(UserName.self, key: "Charlie")?.value == UserRow(name: "Charlie"))
	}

	@Test("ts_kv_store::index::test_two_indexes::both_indexes_queryable_after_base_insert")
	func both_indexes_queryable_after_base_insert() throws {
		var store = StoreDatabase()
		try store.insert(
			People.self,
			owner: "owner",
			key: 1,
			value: Person(email: "a@example.com", username: Array("alice".utf8))
		)
		#expect(try store.read.get(PersonEmail.self, key: "a@example.com")?.key == 1)
		#expect(try store.read.get(PersonUsername.self, key: Array("alice".utf8))?.key == 1)
	}

	@Test("ts_kv_store::index::test_two_indexes::each_index_returns_correct_value")
	func each_index_returns_correct_value() throws {
		var store = StoreDatabase()
		try store.insert(
			People.self,
			owner: "owner",
			key: 1,
			value: Person(email: "a@example.com", username: Array("alice".utf8))
		)
		try store.insert(
			People.self,
			owner: "owner",
			key: 2,
			value: Person(email: "b@example.com", username: Array("bob".utf8))
		)
		#expect(try store.read.get(PersonEmail.self, key: "a@example.com")?.key == 1)
		#expect(
			try store.read.get(PersonEmail.self, key: "a@example.com")?.value
				== Person(email: "a@example.com", username: Array("alice".utf8))
		)
		#expect(try store.read.get(PersonUsername.self, key: Array("bob".utf8))?.key == 2)
		#expect(
			try store.read.get(PersonUsername.self, key: Array("bob".utf8))?.value
				== Person(email: "b@example.com", username: Array("bob".utf8))
		)
	}

	@Test("ts_kv_store::index::test_two_indexes::base_remove_clears_both_indexes")
	func base_remove_clears_both_indexes() throws {
		var store = StoreDatabase()
		try store.insert(
			People.self,
			owner: "owner",
			key: 1,
			value: Person(email: "a@example.com", username: Array("alice".utf8))
		)
		try store.delete(People.self, owner: "owner", key: 1)
		#expect(try store.read.get(PersonEmail.self, key: "a@example.com") == nil)
		#expect(try store.read.get(PersonUsername.self, key: Array("alice".utf8)) == nil)
	}

	@Test("ts_kv_store::index::test_two_indexes::base_clear_clears_both_indexes")
	func base_clear_clears_both_indexes() throws {
		var store = StoreDatabase()
		try store.insert(
			People.self,
			owner: "owner",
			key: 1,
			value: Person(email: "a@example.com", username: Array("alice".utf8))
		)
		try store.clear(People.self, owner: "owner")
		#expect(try store.read.get(PersonEmail.self, key: "a@example.com") == nil)
		#expect(try store.read.get(PersonUsername.self, key: Array("alice".utf8)) == nil)
	}

	@Test("ts_kv_store::index::test_two_indexes::table_with_iter_mut_updates_both_indexes")
	func table_with_iter_mut_updates_both_indexes() throws {
		var store = StoreDatabase()
		try store.insert(
			People.self,
			owner: "owner",
			key: 1,
			value: Person(email: "a@example.com", username: Array("alice".utf8))
		)
		try store.updateEach(People.self, owner: "owner") { _, value in
			value = Person(email: "b@example.com", username: Array("bob".utf8))
			return false
		}
		#expect(try store.read.get(PersonEmail.self, key: "b@example.com")?.key == 1)
		#expect(try store.read.get(PersonUsername.self, key: Array("bob".utf8))?.key == 1)
		#expect(try store.read.get(PersonEmail.self, key: "a@example.com") == nil)
		#expect(try store.read.get(PersonUsername.self, key: Array("alice".utf8)) == nil)
	}

	@Test("ts_kv_store::index::test_transactional_index::txn_index_get_returns_none_when_absent")
	func txn_index_get_returns_none_when_absent() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			#expect(try txn.read.get(UserName.self, key: "Alice") == nil)
		}
	}

	@Test("ts_kv_store::index::test_transactional_index::txn_base_insert_updates_index")
	func txn_base_insert_updates_index() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(Users.self, key: 1, value: UserRow(name: "Alice"))
			#expect(try txn.read.get(UserName.self, key: "Alice")?.key == 1)
			#expect(try txn.read.get(UserName.self, key: "Alice")?.value == UserRow(name: "Alice"))
		}
	}

	@Test(
		"ts_kv_store::index::test_transactional_index::txn_base_mutate_updates_index_on_field_change"
	)
	func txn_base_mutate_updates_index_on_field_change() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(Users.self, key: 1, value: UserRow(name: "Alice"))
			try txn.update(Users.self, key: 1) { $0.name = "Bob" }
			#expect(try txn.read.get(UserName.self, key: "Alice") == nil)
			#expect(try txn.read.get(UserName.self, key: "Bob")?.key == 1)
			#expect(try txn.read.get(UserName.self, key: "Bob")?.value == UserRow(name: "Bob"))
		}
	}

	@Test("ts_kv_store::index::test_transactional_index::txn_base_remove_updates_index")
	func txn_base_remove_updates_index() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(Users.self, key: 1, value: UserRow(name: "Alice"))
			try txn.delete(Users.self, key: 1)
			#expect(try txn.read.get(UserName.self, key: "Alice") == nil)
		}
	}

	@Test("ts_kv_store::index::test_transactional_index::txn_base_clear_updates_index")
	func txn_base_clear_updates_index() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(Users.self, key: 1, value: UserRow(name: "Alice"))
			try txn.insert(Users.self, key: 2, value: UserRow(name: "Bob"))
			try txn.clear(Users.self)
			#expect(try txn.read.get(UserName.self, key: "Alice") == nil)
			#expect(try txn.read.get(UserName.self, key: "Bob") == nil)
		}
	}

	@Test(
		"ts_kv_store::index::test_transactional_index::txn_base_iter_mut_updates_index_on_field_change"
	)
	func txn_base_iter_mut_updates_index_on_field_change() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(Users.self, key: 1, value: UserRow(name: "Alice"))
			try txn.updateEach(Users.self) { _, value in
				value.name = "Charlie"
				return false
			}
			#expect(try txn.read.get(UserName.self, key: "Alice") == nil)
			#expect(try txn.read.get(UserName.self, key: "Charlie")?.key == 1)
			#expect(try txn.read.get(UserName.self, key: "Charlie")?.value == UserRow(name: "Charlie"))
		}
	}

	@Test(
		"ts_kv_store::index::test_transactional_index::txn_base_iter_mut_after_clear_keeps_new_rows_indexed"
	)
	func txn_base_iter_mut_after_clear_keeps_new_rows_indexed() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(Users.self, key: 1, value: UserRow(name: "Alice"))
			try txn.clear(Users.self)
			try txn.insert(Users.self, key: 2, value: UserRow(name: "Bob"))
			try txn.updateEach(Users.self) { _, value in
				value.name.append("!")
				return true
			}
			try txn.commit()
		}
		#expect(try store.read.get(UserName.self, key: "Alice") == nil)
		#expect(try store.read.get(UserName.self, key: "Bob") == nil)
		#expect(try store.read.get(UserName.self, key: "Bob!")?.key == 2)
		#expect(try store.read.get(UserName.self, key: "Bob!")?.value == UserRow(name: "Bob!"))
	}

	@Test(
		"ts_kv_store::index::test_transactional_index::txn_base_iter_mut_after_clear_unmodified_stays_indexed"
	)
	func txn_base_iter_mut_after_clear_unmodified_stays_indexed() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.clear(Users.self)
			try txn.insert(Users.self, key: 2, value: UserRow(name: "Bob"))
			try txn.updateEach(Users.self) { _, value in true }
			try txn.commit()
		}
		#expect(try store.read.get(UserName.self, key: "Alice") == nil)
		#expect(try store.read.get(UserName.self, key: "Bob")?.key == 2)
		#expect(try store.read.get(UserName.self, key: "Bob")?.value == UserRow(name: "Bob"))
	}

	@Test(
		"ts_kv_store::index::test_transactional_index::txn_base_iter_mut_after_remove_keeps_index_consistent"
	)
	func txn_base_iter_mut_after_remove_keeps_index_consistent() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(Users.self, key: 1, value: UserRow(name: "Alice"))
			try txn.insert(Users.self, key: 2, value: UserRow(name: "Bob"))
			try txn.delete(Users.self, key: 1)
			try txn.updateEach(Users.self) { _, value in
				value.name.append("!")
				return true
			}
			try txn.commit()
		}
		#expect(try store.read.get(UserName.self, key: "Alice") == nil)
		#expect(try store.read.get(UserName.self, key: "Alice!") == nil)
		#expect(try store.read.get(UserName.self, key: "Bob") == nil)
		#expect(try store.read.get(UserName.self, key: "Bob!")?.key == 2)
		#expect(try store.read.get(UserName.self, key: "Bob!")?.value == UserRow(name: "Bob!"))
	}

	@Test("ts_kv_store::index::test_transactional_index::ro_txn_index_get_returns_none_when_absent")
	func ro_txn_index_get_returns_none_when_absent() throws {
		let store = StoreDatabase()
		let ro = store.read
		#expect(try ro.get(UserName.self, key: "Alice") == nil)
	}

	@Test(
		"ts_kv_store::index::test_transactional_index::ro_txn_index_get_returns_value_inserted_before_txn"
	)
	func ro_txn_index_get_returns_value_inserted_before_txn() throws {
		var store = StoreDatabase()
		try store.insert(Users.self, owner: "owner", key: 1, value: UserRow(name: "Alice"))
		let ro = store.read
		#expect(try ro.get(UserName.self, key: "Alice")?.key == 1)
		#expect(try ro.get(UserName.self, key: "Alice")?.value == UserRow(name: "Alice"))
	}

	@Test("ts_kv_store::index::test_transactional_index::ro_txn_index_with_returns_some")
	func ro_txn_index_with_returns_some() throws {
		var store = StoreDatabase()
		try store.insert(Users.self, owner: "owner", key: 1, value: UserRow(name: "Alice"))
		let ro = store.read
		let length = try ro.with(UserName.self, key: "Alice") { key, value in
			#expect(key == 1)
			return value.name.count
		}
		#expect(length == 5)
	}

	@Test("ts_kv_store::index::test_transactional_index::ro_txn_index_iter_cloned_yields_rows")
	func ro_txn_index_iter_cloned_yields_rows() throws {
		var store = StoreDatabase()
		try store.insert(Users.self, owner: "owner", key: 1, value: UserRow(name: "Alice"))
		try store.insert(Users.self, owner: "owner", key: 2, value: UserRow(name: "Bob"))
		let ro = store.read
		let rows = try ro.indexRows(UserName.self).sorted { $0.index < $1.index }
		#expect(rows.map { $0.index } == ["Alice", "Bob"])
		#expect(rows.map { $0.key } == [1, 2])
		#expect(rows.map { $0.value } == [UserRow(name: "Alice"), UserRow(name: "Bob")])
	}

	@Test("ts_kv_store::index::test_transactional_index::ro_txn_index_for_each_yields_rows")
	func ro_txn_index_for_each_yields_rows() throws {
		var store = StoreDatabase()
		try store.insert(Users.self, owner: "owner", key: 1, value: UserRow(name: "Alice"))
		try store.insert(Users.self, owner: "owner", key: 2, value: UserRow(name: "Bob"))
		let ro = store.read
		let rows = try ro.indexRows(UserName.self).sorted { $0.index < $1.index }
		#expect(rows.map { $0.index } == ["Alice", "Bob"])
		#expect(rows.map { $0.key } == [1, 2])
		#expect(rows.map { $0.value } == [UserRow(name: "Alice"), UserRow(name: "Bob")])
	}

	@Test("ts_kv_store::index::test_poison::ops_return_error_when_poisoned")
	func ops_return_error_when_poisoned() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(
				PoisonUsers.self,
				key: 1,
				value: PoisonRow(name: "Alice", email: "alice1@x.com")
			)
			try txn.insert(
				PoisonUsers.self,
				key: 2,
				value: PoisonRow(name: "Alice", email: "alice2@x.com")
			)
			#expect(throws: StoreError.nonUniqueIndexKey("Users by name")) {
				try txn.read.checkConsistent(PoisonName.self)
			}
			#expect(throws: StoreError.nonUniqueIndexKey("Users by name")) {
				try txn.read.get(PoisonName.self, key: "Alice")
			}
			#expect(throws: StoreError.nonUniqueIndexKey("Users by name")) {
				try txn.read.with(PoisonName.self, key: "Alice") { _, _ in
					Issue.record("Poisoned index called callback")
				}
			}
		}
	}

	@Test("ts_kv_store::index::test_poison::check_consistent_ok_when_unique")
	func check_consistent_ok_when_unique() throws {
		var store = StoreDatabase()
		try store.insert(
			PoisonUsers.self,
			owner: "owner",
			key: 1,
			value: PoisonRow(name: "Alice", email: "alice1@x.com")
		)
		try store.read.checkConsistent(PoisonName.self)
	}

	@Test("ts_kv_store::index::test_poison::base_table_unaffected_when_index_poisoned")
	func base_table_unaffected_when_index_poisoned() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(
				PoisonUsers.self,
				key: 1,
				value: PoisonRow(name: "Alice", email: "alice1@x.com")
			)
			try txn.insert(
				PoisonUsers.self,
				key: 2,
				value: PoisonRow(name: "Alice", email: "alice2@x.com")
			)
			#expect(
				txn.read.get(PoisonUsers.self, key: 1) == PoisonRow(name: "Alice", email: "alice1@x.com")
			)
			#expect(
				txn.read.get(PoisonUsers.self, key: 2) == PoisonRow(name: "Alice", email: "alice2@x.com")
			)
		}
	}

	@Test("ts_kv_store::index::test_poison::sibling_index_not_poisoned")
	func sibling_index_not_poisoned() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(
				PoisonUsers.self,
				key: 1,
				value: PoisonRow(name: "Alice", email: "alice1@x.com")
			)
			try txn.insert(
				PoisonUsers.self,
				key: 2,
				value: PoisonRow(name: "Alice", email: "alice2@x.com")
			)
			#expect(throws: StoreError.nonUniqueIndexKey("Users by name")) {
				try txn.read.checkConsistent(PoisonName.self)
			}
			try txn.read.checkConsistent(PoisonEmail.self)
			#expect(try txn.read.get(PoisonEmail.self, key: "alice1@x.com")?.key == 1)
			#expect(
				try txn.read.get(PoisonEmail.self, key: "alice1@x.com")?.value
					== PoisonRow(name: "Alice", email: "alice1@x.com")
			)
			#expect(try txn.read.get(PoisonEmail.self, key: "alice2@x.com")?.key == 2)
			#expect(
				try txn.read.get(PoisonEmail.self, key: "alice2@x.com")?.value
					== PoisonRow(name: "Alice", email: "alice2@x.com")
			)
		}
	}

	@Test("ts_kv_store::index::test_poison::txn_get_returns_error_when_poisoned")
	func txn_get_returns_error_when_poisoned() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(
				PoisonUsers.self,
				key: 1,
				value: PoisonRow(name: "Alice", email: "alice1@x.com")
			)
			try txn.insert(
				PoisonUsers.self,
				key: 2,
				value: PoisonRow(name: "Alice", email: "alice2@x.com")
			)
			#expect(throws: StoreError.nonUniqueIndexKey("Users by name")) {
				try txn.read.get(PoisonName.self, key: "Alice")
			}
		}
	}

	@Test("ts_kv_store::index::test_poison::txn_check_consistent_errors_when_poisoned")
	func txn_check_consistent_errors_when_poisoned() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(
				PoisonUsers.self,
				key: 1,
				value: PoisonRow(name: "Alice", email: "alice1@x.com")
			)
			try txn.insert(
				PoisonUsers.self,
				key: 2,
				value: PoisonRow(name: "Alice", email: "alice2@x.com")
			)
			#expect(throws: StoreError.nonUniqueIndexKey("Users by name")) {
				try txn.read.checkConsistent(PoisonName.self)
			}
		}
	}

	@Test("ts_kv_store::index::test_poison::txn_commit_fails_when_index_poisoned")
	func txn_commit_fails_when_index_poisoned() throws {
		var store = StoreDatabase()
		#expect(throws: StoreError.nonUniqueIndexKey("Users by name")) {
			try store.transaction(owner: "owner") { txn throws(StoreError) in
				try txn.insert(
					PoisonUsers.self,
					key: 1,
					value: PoisonRow(name: "Alice", email: "alice1@x.com")
				)
				try txn.insert(
					PoisonUsers.self,
					key: 2,
					value: PoisonRow(name: "Alice", email: "alice2@x.com")
				)
				try txn.commit()
			}
		}
		#expect(store.read.rows(PoisonUsers.self).isEmpty)
		try store.read.checkConsistent(PoisonName.self)
	}

	@Test("ts_kv_store::index::test_poison::txn_poison_rolled_back_on_drop")
	func txn_poison_rolled_back_on_drop() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(
				PoisonUsers.self,
				key: 1,
				value: PoisonRow(name: "Alice", email: "alice1@x.com")
			)
			try txn.insert(
				PoisonUsers.self,
				key: 2,
				value: PoisonRow(name: "Alice", email: "alice2@x.com")
			)
		}
		try store.read.checkConsistent(PoisonName.self)
		#expect(try store.read.get(PoisonName.self, key: "Alice") == nil)
		#expect(store.read.rows(PoisonUsers.self).isEmpty)
	}

	@Test("ts_kv_store::index::test_poison::txn_poison_against_committed_rolled_back")
	func txn_poison_against_committed_rolled_back() throws {
		var store = StoreDatabase()
		try store.insert(
			PoisonUsers.self,
			owner: "owner",
			key: 1,
			value: PoisonRow(name: "Alice", email: "alice1@x.com")
		)
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(
				PoisonUsers.self,
				key: 2,
				value: PoisonRow(name: "Alice", email: "alice2@x.com")
			)
		}
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(PoisonUsers.self, key: 3, value: PoisonRow(name: "Bob", email: "bob@x.com"))
			try txn.commit()
		}
		try store.read.checkConsistent(PoisonName.self)
		#expect(try store.read.get(PoisonName.self, key: "Alice")?.key == 1)
		#expect(
			try store.read.get(PoisonName.self, key: "Alice")?.value
				== PoisonRow(name: "Alice", email: "alice1@x.com")
		)
		#expect(try store.read.get(PoisonName.self, key: "Bob")?.key == 3)
		#expect(
			try store.read.get(PoisonName.self, key: "Bob")?.value
				== PoisonRow(name: "Bob", email: "bob@x.com")
		)
	}

	@Test("ts_kv_store::index::test_poison::assert_unique_distinct_keys_ok")
	func assert_unique_distinct_keys_ok() throws {
		var store = StoreDatabase()
		try store.insert(
			AssertingUsers.self,
			owner: "owner",
			key: 1,
			value: PoisonRow(name: "Alice", email: "alice1@x.com")
		)
		try store.insert(
			AssertingUsers.self,
			owner: "owner",
			key: 2,
			value: PoisonRow(name: "Bob", email: "bob@x.com")
		)
		#expect(try store.read.get(AssertingName.self, key: "Alice")?.key == 1)
		#expect(
			try store.read.get(AssertingName.self, key: "Alice")?.value
				== PoisonRow(name: "Alice", email: "alice1@x.com")
		)
	}

	@Test("ts_kv_store::index::test_poison::assert_unique_duplicate_base_insert_panics")
	func assert_unique_duplicate_base_insert_panics() throws {
		var store = StoreDatabase()
		try store.insert(
			AssertingUsers.self,
			owner: "owner",
			key: 1,
			value: PoisonRow(name: "Alice", email: "alice1@x.com")
		)
		#expect(throws: StoreError.nonUniqueIndexKey("AssertingUsers by name")) {
			try store.insert(
				AssertingUsers.self,
				owner: "owner",
				key: 2,
				value: PoisonRow(name: "Alice", email: "alice2@x.com")
			)
		}
	}

	@Test("ts_kv_store::index::test_poison::raw_base_try_insert_duplicate_errors_and_rolls_back")
	func raw_base_try_insert_duplicate_errors_and_rolls_back() throws {
		var store = StoreDatabase()
		try store.insert(
			PoisonUsers.self,
			owner: "owner",
			key: 1,
			value: PoisonRow(name: "Alice", email: "alice1@x.com")
		)
		#expect(throws: StoreError.nonUniqueIndexKey("Users by name")) {
			try store.insert(
				PoisonUsers.self,
				owner: "owner",
				key: 2,
				value: PoisonRow(name: "Alice", email: "alice2@x.com")
			)
		}
		try store.read.checkConsistent(PoisonName.self)
		#expect(try store.read.get(PoisonName.self, key: "Alice")?.key == 1)
		#expect(
			try store.read.get(PoisonName.self, key: "Alice")?.value
				== PoisonRow(name: "Alice", email: "alice1@x.com")
		)
		#expect(
			store.read.get(PoisonUsers.self, key: 1) == PoisonRow(name: "Alice", email: "alice1@x.com")
		)
		#expect(store.read.get(PoisonUsers.self, key: 2) == nil)
	}

	@Test("ts_kv_store::index::test_poison::raw_base_insert_duplicate_panics_and_rolls_back")
	func raw_base_insert_duplicate_panics_and_rolls_back() throws {
		var store = StoreDatabase()
		try store.insert(
			PoisonUsers.self,
			owner: "owner",
			key: 1,
			value: PoisonRow(name: "Alice", email: "alice1@x.com")
		)
		#expect(throws: StoreError.nonUniqueIndexKey("Users by name")) {
			try store.insert(
				PoisonUsers.self,
				owner: "owner",
				key: 2,
				value: PoisonRow(name: "Alice", email: "alice2@x.com")
			)
		}
		try store.read.checkConsistent(PoisonName.self)
		#expect(try store.read.get(PoisonName.self, key: "Alice")?.key == 1)
		#expect(
			try store.read.get(PoisonName.self, key: "Alice")?.value
				== PoisonRow(name: "Alice", email: "alice1@x.com")
		)
		#expect(
			store.read.get(PoisonUsers.self, key: 1) == PoisonRow(name: "Alice", email: "alice1@x.com")
		)
		#expect(store.read.get(PoisonUsers.self, key: 2) == nil)
	}

	@Test("ts_kv_store::index::test_poison::raw_with_mut_collision_returns_error_and_rolls_back")
	func raw_with_mut_collision_returns_error_and_rolls_back() throws {
		var store = StoreDatabase()
		try store.insert(
			PoisonUsers.self,
			owner: "owner",
			key: 1,
			value: PoisonRow(name: "Alice", email: "alice1@x.com")
		)
		try store.insert(
			PoisonUsers.self,
			owner: "owner",
			key: 2,
			value: PoisonRow(name: "Bob", email: "bob@x.com")
		)
		#expect(throws: StoreError.nonUniqueIndexKey("Users by name")) {
			try store.update(PoisonUsers.self, owner: "owner", key: 2) { $0.name = "Alice" }
		}
		#expect(store.read.get(PoisonUsers.self, key: 2) == PoisonRow(name: "Bob", email: "bob@x.com"))
		try store.read.checkConsistent(PoisonName.self)
		#expect(try store.read.get(PoisonName.self, key: "Bob")?.key == 2)
		#expect(try store.read.get(PoisonName.self, key: "Alice")?.key == 1)
	}

	@Test("ts_kv_store::index::test_poison::raw_with_mut_panic_rolls_back")
	func raw_with_mut_panic_rolls_back() throws {
		var store = StoreDatabase()
		try store.insert(
			PoisonUsers.self,
			owner: "owner",
			key: 1,
			value: PoisonRow(name: "Alice", email: "alice1@x.com")
		)
		#expect(throws: StoreError.transactionFailed) {
			try store.update(PoisonUsers.self, owner: "owner", key: 1) { value throws(StoreError) in
				value.name = "Zelda"
				throw .transactionFailed
			}
		}
		#expect(
			store.read.get(PoisonUsers.self, key: 1) == PoisonRow(name: "Alice", email: "alice1@x.com")
		)
		try store.read.checkConsistent(PoisonName.self)
		#expect(try store.read.get(PoisonName.self, key: "Alice")?.key == 1)
		#expect(try store.read.get(PoisonName.self, key: "Zelda") == nil)
	}
}
