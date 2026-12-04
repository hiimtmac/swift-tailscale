// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from ts_kv_store at b44db0da2dc2cc4becd58d1337e81267cf426e17.

import Testing

@testable import Store

@Suite("ts_kv_store::transactions::test")
struct TransactionPortTests {
	@Test("try_begin_transaction_returns_some_when_unlocked")
	func try_begin_transaction_returns_some_when_unlocked() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			#expect(txn.read.get(Count.self) == nil)
		}
	}

	@Test("begin_ro_transaction_works")
	func begin_ro_transaction_works() throws {
		var store = StoreDatabase()
		try store.insert(Count.self, owner: "owner", value: 7)
		let ro = store.read
		#expect(ro.get(Count.self) == 7)
	}

	@Test("try_begin_ro_transaction_returns_some_when_unlocked")
	func try_begin_ro_transaction_returns_some_when_unlocked() throws {
		let store = StoreDatabase()
		let read = store.read
		#expect(read.get(Count.self) == nil)
	}

	@Test("try_begin_transaction_after_commit_sees_committed")
	func try_begin_transaction_after_commit_sees_committed() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(Count.self, value: 7)
			try txn.commit()
		}

		try store.transaction(owner: "owner") { txn throws(StoreError) in
			#expect(txn.read.get(Count.self) == 7)
		}
	}

	@Test("try_begin_ro_transaction_after_commit_sees_committed")
	func try_begin_ro_transaction_after_commit_sees_committed() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(Count.self, value: 7)
			try txn.commit()
		}

		let ro = store.read
		#expect(ro.get(Count.self) == 7)
	}

	@Test("try_begin_ro_transaction_after_rollback_sees_pre_txn")
	func try_begin_ro_transaction_after_rollback_sees_pre_txn() throws {
		var store = StoreDatabase()
		try store.insert(Count.self, owner: "owner", value: 1)
		do {
			try store.transaction(owner: "owner") { txn throws(StoreError) in
				try txn.insert(Count.self, value: 2)
			}
		}
		let ro = store.read
		#expect(ro.get(Count.self) == 1)
	}

	@Test("txn_get_returns_none_when_absent")
	func txn_get_returns_none_when_absent() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			#expect(txn.read.get(Count.self) == nil)
		}
	}

	@Test("txn_get_returns_value_inserted_in_same_txn")
	func txn_get_returns_value_inserted_in_same_txn() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(Count.self, value: 42)
			#expect(txn.read.get(Count.self) == 42)
		}
	}

	@Test("txn_get_returns_value_inserted_before_txn")
	func txn_get_returns_value_inserted_before_txn() throws {
		var store = StoreDatabase()
		try store.insert(Count.self, owner: "owner", value: 5)
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			#expect(txn.read.get(Count.self) == 5)
		}
	}

	@Test("txn_with_returns_none_and_does_not_call_f_when_absent")
	func txn_with_returns_none_and_does_not_call_f_when_absent() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			var called = false
			let result: Void? = txn.read.with(
				Count.self,
				{ _ in
					called = true
				}
			)
			#expect(result == nil)
			#expect(!called)
		}
	}

	@Test("txn_with_returns_result_of_f")
	func txn_with_returns_result_of_f() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(Count.self, value: 5)
			#expect(txn.read.with(Count.self, { v in v * 2 }) == 10)
		}
	}

	@Test("txn_remove_makes_get_return_none")
	func txn_remove_makes_get_return_none() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(Count.self, value: 1)
			try txn.delete(Count.self)
			#expect(txn.read.get(Count.self) == nil)
		}
	}

	@Test("txn_with_mut_returns_none_and_does_not_call_f_when_absent")
	func txn_with_mut_returns_none_and_does_not_call_f_when_absent() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			var called = false
			let result: Void? = try txn.update(Count.self, { _ in called = true })
			#expect(result == nil)
			#expect(!called)
		}
	}

	@Test("txn_with_mut_does_not_insert_when_absent")
	func txn_with_mut_does_not_insert_when_absent() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.update(Count.self, { v in v = 7 })
			#expect(txn.read.get(Count.self) == nil)
		}
	}

	@Test("txn_with_mut_mutates_value_inserted_before_txn")
	func txn_with_mut_mutates_value_inserted_before_txn() throws {
		var store = StoreDatabase()
		try store.insert(Count.self, owner: "owner", value: 5)
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.update(Count.self, { v in v *= 2 })
			#expect(txn.read.get(Count.self) == 10)
		}
	}

	@Test("txn_with_mut_mutates_value_inserted_in_same_txn")
	func txn_with_mut_mutates_value_inserted_in_same_txn() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(Count.self, value: 5)
			try txn.update(Count.self, { v in v *= 2 })
			#expect(txn.read.get(Count.self) == 10)
		}
	}

	@Test("txn_with_mut_sees_previous_with_mut_in_same_txn")
	func txn_with_mut_sees_previous_with_mut_in_same_txn() throws {
		var store = StoreDatabase()
		try store.insert(Count.self, owner: "owner", value: 0)
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.update(Count.self, { v in v += 1 })
			try txn.update(Count.self, { v in v += 1 })
			try txn.update(Count.self, { v in v += 1 })
			#expect(txn.read.get(Count.self) == 3)
		}
	}

	@Test("txn_with_mut_returns_none_after_remove_in_same_txn")
	func txn_with_mut_returns_none_after_remove_in_same_txn() throws {
		var store = StoreDatabase()
		try store.insert(Count.self, owner: "owner", value: 5)
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.delete(Count.self)
			var called = false
			let result: Void? = try txn.update(Count.self, { _ in called = true })
			#expect(result == nil)
			#expect(!called)
			#expect(txn.read.get(Count.self) == nil)
		}
	}

	@Test("txn_insert_wrong_owner_panics")
	func txn_insert_wrong_owner_panics() throws {
		#if DEBUG
			var store = StoreDatabase()
			try store.insert(Count.self, owner: "owner", value: 1)
			#expect(throws: StoreError.ownershipViolation) {
				try store.transaction(owner: "other") { txn throws(StoreError) in
					try txn.insert(Count.self, value: 5)
				}
			}
		#endif
	}

	@Test("txn_with_mut_wrong_owner_panics")
	func txn_with_mut_wrong_owner_panics() throws {
		#if DEBUG
			var store = StoreDatabase()
			try store.insert(Count.self, owner: "owner", value: 1)
			#expect(throws: StoreError.ownershipViolation) {
				try store.transaction(owner: "other") { txn throws(StoreError) in
					try txn.update(Count.self) { $0 = 5 }
				}
			}
		#endif
	}

	@Test("txn_remove_wrong_owner_panics")
	func txn_remove_wrong_owner_panics() throws {
		#if DEBUG
			var store = StoreDatabase()
			try store.insert(Count.self, owner: "owner", value: 1)
			#expect(throws: StoreError.ownershipViolation) {
				try store.transaction(owner: "other") { txn throws(StoreError) in
					try txn.delete(Count.self)
				}
			}
		#endif
	}

	@Test("txn_table_get_returns_none_when_absent")
	func txn_table_get_returns_none_when_absent() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			#expect(txn.read.get(Items.self, key: "missing") == nil)
		}
	}

	@Test("txn_table_get_returns_value_after_insert")
	func txn_table_get_returns_value_after_insert() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(Items.self, key: "k", value: "val")
			#expect(txn.read.get(Items.self, key: "k") == "val")
		}
	}

	@Test("txn_table_with_returns_none_and_does_not_call_f_when_absent")
	func txn_table_with_returns_none_and_does_not_call_f_when_absent() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			var called = false
			let result: Void? = txn.read.with(
				Items.self,
				key: "missing",
				{ _ in
					called = true
				}
			)
			#expect(result == nil)
			#expect(!called)
		}
	}

	@Test("txn_table_with_returns_some_after_insert")
	func txn_table_with_returns_some_after_insert() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(Items.self, key: "k", value: "val")
			#expect(txn.read.with(Items.self, key: "k", { s in s.count }) == 3)
		}
	}

	@Test("txn_table_mutate_returns_none_when_absent")
	func txn_table_mutate_returns_none_when_absent() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			#expect(try txn.update(Items.self, key: "missing", { v in v.count }) == nil)
		}
	}

	@Test("txn_table_mutate_modifies_value")
	func txn_table_mutate_modifies_value() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(Items.self, key: "k", value: "hello")
			try txn.update(Items.self, key: "k", { v in v.append("!") })
			#expect(txn.read.get(Items.self, key: "k") == "hello!")
		}
	}

	@Test("txn_table_remove_makes_get_return_none")
	func txn_table_remove_makes_get_return_none() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(Items.self, key: "k", value: "v")
			try txn.delete(Items.self, key: "k")
			#expect(txn.read.get(Items.self, key: "k") == nil)
		}
	}

	@Test("txn_table_clear_removes_all_rows")
	func txn_table_clear_removes_all_rows() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(Items.self, key: "a", value: "alpha")
			try txn.insert(Items.self, key: "b", value: "beta")
			try txn.insert(Items.self, key: "c", value: "gamma")
			try txn.clear(Items.self)
			#expect(txn.read.rows(Items.self).isEmpty)
		}
	}

	@Test("txn_table_is_empty_on_fresh_store")
	func txn_table_is_empty_on_fresh_store() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			#expect(txn.read.rows(Items.self).isEmpty)
		}
	}

	@Test("txn_table_len_reflects_inserts")
	func txn_table_len_reflects_inserts() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(Items.self, key: "a", value: "alpha")
			try txn.insert(Items.self, key: "b", value: "beta")
			#expect(txn.read.count(Items.self) == 2)
		}
	}

	@Test("txn_table_iter_empty")
	func txn_table_iter_empty() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			#expect(txn.read.rows(Items.self).count == 0)
		}
	}

	@Test("txn_table_iter_yields_inserted_rows")
	func txn_table_iter_yields_inserted_rows() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(Items.self, key: "a", value: "alpha")
			try txn.insert(Items.self, key: "b", value: "beta")
			let items = txn.read.rows(Items.self)
			#expect(items == ["a": "alpha", "b": "beta"])
		}
	}

	@Test("txn_table_for_each_empty_calls_closure_zero_times")
	func txn_table_for_each_empty_calls_closure_zero_times() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			var count = 0
			txn.read.rows(Items.self).forEach({ _ in count += 1 })
			#expect(count == 0)
		}
	}

	@Test("txn_table_for_each_yields_all_rows")
	func txn_table_for_each_yields_all_rows() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(Items.self, key: "a", value: "alpha")
			try txn.insert(Items.self, key: "b", value: "beta")
			var items: [String: String] = [:]
			for (key, value) in txn.read.rows(Items.self) { items[key] = value }
			#expect(items == ["a": "alpha", "b": "beta"])
		}
	}

	@Test("txn_table_iter_mut_modifies_values")
	func txn_table_iter_mut_modifies_values() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(Items.self, key: "k", value: "hello")
			try txn.updateEach(Items.self) { _, value in
				value.append("!")
				return false
			}
			#expect(txn.read.get(Items.self, key: "k") == "hello!")
		}
	}

	@Test("txn_table_iter_mut_empty_yields_none")
	func txn_table_iter_mut_empty_yields_none() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			let count = try txn.updateEach(Items.self) { _, _ in
				Issue.record("Unexpected row")
				return true
			}
			#expect(count == 0)
		}
	}

	@Test("txn_table_iter_mut_visits_all_rows")
	func txn_table_iter_mut_visits_all_rows() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(Items.self, key: "a", value: "x")
			try txn.insert(Items.self, key: "b", value: "y")
			try txn.insert(Items.self, key: "c", value: "z")
			try txn.updateEach(Items.self) { _, value in
				value.append("!")
				return true
			}
			#expect(txn.read.rows(Items.self) == ["a": "x!", "b": "y!", "c": "z!"])
		}
	}

	@Test("txn_table_iter_mut_skips_removed_key")
	func txn_table_iter_mut_skips_removed_key() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(Items.self, key: "a", value: "x")
			try txn.insert(Items.self, key: "b", value: "y")
			try txn.insert(Items.self, key: "c", value: "z")
			try txn.delete(Items.self, key: "b")
			var keys: [String] = []
			try txn.updateEach(Items.self) { key, _ in
				keys.append(key)
				return true
			}
			#expect(keys.sorted() == ["a", "c"])
			try txn.updateEach(Items.self) { _, value in
				value.append("!")
				return true
			}
			#expect(txn.read.rows(Items.self) == ["a": "x!", "c": "z!"])
		}
	}

	@Test("txn_table_iter_mut_after_clear_visits_only_new_rows")
	func txn_table_iter_mut_after_clear_visits_only_new_rows() throws {
		var store = StoreDatabase()
		try store.insert(Items.self, owner: "owner", key: "a", value: "x")
		try store.insert(Items.self, owner: "owner", key: "b", value: "y")
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.clear(Items.self)
			try txn.insert(Items.self, key: "c", value: "z")
			var visited: [String] = []
			try txn.updateEach(Items.self) { key, _ in
				visited.append(key)
				return true
			}
			#expect(visited == ["c"])
			try txn.updateEach(Items.self) { _, value in
				value.append("!")
				return false
			}
			#expect(txn.read.get(Items.self, key: "c") == "z!")
		}
	}

	@Test("txn_iter_mut_rollback_discards_changes")
	func txn_iter_mut_rollback_discards_changes() throws {
		var store = StoreDatabase()
		try store.insert(Items.self, owner: "owner", key: "a", value: "x")
		try store.insert(Items.self, owner: "owner", key: "b", value: "y")
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.updateEach(Items.self) { _, value in
				value.append("!")
				return true
			}
			try txn.rollback()
		}
		#expect(store.read.rows(Items.self) == ["a": "x", "b": "y"])
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			var visited: [String: String] = [:]
			try txn.updateEach(Items.self) { key, value in
				visited[key] = value
				return true
			}
			#expect(visited == ["a": "x", "b": "y"])
		}
	}

	@Test("txn_no_op_with_mut_commit_leaves_value_unchanged")
	func txn_no_op_with_mut_commit_leaves_value_unchanged() throws {
		var store = StoreDatabase()
		try store.insert(Items.self, owner: "owner", key: "k", value: "a")

		try store.transaction(owner: "owner") { txn throws(StoreError) in
			#expect(try txn.update(Items.self, key: "k", { v in v.count }) == 1)
			try txn.commit()
		}

		#expect(store.read.get(Items.self, key: "k") == "a")
	}

	@Test("txn_no_op_with_mut_then_rollback_preserves_value")
	func txn_no_op_with_mut_then_rollback_preserves_value() throws {
		var store = StoreDatabase()
		try store.insert(Items.self, owner: "owner", key: "k", value: "a")
		do {
			try store.transaction(owner: "owner") { txn throws(StoreError) in
				try txn.update(Items.self, key: "k", { _ in })
			}
		}
		#expect(store.read.get(Items.self, key: "k") == "a")
		do {
			try store.transaction(owner: "owner") { txn throws(StoreError) in
				try txn.insert(Items.self, key: "k", value: "b")
			}
		}

		#expect(store.read.get(Items.self, key: "k") == "a")
	}

	@Test("txn_no_op_iter_mut_then_rollback_preserves_value")
	func txn_no_op_iter_mut_then_rollback_preserves_value() throws {
		var store = StoreDatabase()
		try store.insert(Items.self, owner: "owner", key: "k", value: "a")
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			let count = try txn.updateEach(Items.self) { _, _ in true }
			#expect(count == 1)
		}
		#expect(store.read.get(Items.self, key: "k") == "a")
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(Items.self, key: "k", value: "b")
		}
		#expect(store.read.get(Items.self, key: "k") == "a")
	}

	@Test("txn_table_iter_keys_cloned_empty")
	func txn_table_iter_keys_cloned_empty() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			let keys = Array(txn.read.rows(Items.self).keys)
			#expect(keys.isEmpty)
		}
	}

	@Test("txn_table_iter_keys_cloned_yields_all_keys")
	func txn_table_iter_keys_cloned_yields_all_keys() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(Items.self, key: "a", value: "alpha")
			try txn.insert(Items.self, key: "b", value: "beta")
			var keys = Array(txn.read.rows(Items.self).keys)
			keys.sort()
			#expect(keys == ["a", "b"])
		}
	}

	@Test("txn_table_iter_values_cloned_empty")
	func txn_table_iter_values_cloned_empty() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			let values = Array(txn.read.rows(Items.self).values)
			#expect(values.isEmpty)
		}
	}

	@Test("txn_table_iter_values_cloned_yields_all_values")
	func txn_table_iter_values_cloned_yields_all_values() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(Items.self, key: "a", value: "alpha")
			try txn.insert(Items.self, key: "b", value: "beta")
			var values = Array(txn.read.rows(Items.self).values)
			values.sort()
			#expect(values == ["alpha", "beta"])
		}
	}

	@Test("txn_table_insert_wrong_owner_panics")
	func txn_table_insert_wrong_owner_panics() throws {
		#if DEBUG
			var store = StoreDatabase()

			#expect(throws: StoreError.ownershipViolation) {
				try store.transaction(owner: "other") { txn throws(StoreError) in
					try txn.insert(Items.self, key: "k", value: "v")
				}
			}
		#endif
	}

	@Test("txn_table_mutate_wrong_owner_panics")
	func txn_table_mutate_wrong_owner_panics() throws {
		#if DEBUG
			var store = StoreDatabase()

			#expect(throws: StoreError.ownershipViolation) {
				try store.transaction(owner: "other") { txn throws(StoreError) in
					try txn.update(Items.self, key: "k") { $0.count }
				}
			}
		#endif
	}

	@Test("txn_table_remove_wrong_owner_panics")
	func txn_table_remove_wrong_owner_panics() throws {
		#if DEBUG
			var store = StoreDatabase()

			#expect(throws: StoreError.ownershipViolation) {
				try store.transaction(owner: "other") { txn throws(StoreError) in
					try txn.delete(Items.self, key: "k")
				}
			}
		#endif
	}

	@Test("ro_txn_get_returns_none_when_absent")
	func ro_txn_get_returns_none_when_absent() throws {
		let store = StoreDatabase()
		let ro = store.read
		#expect(ro.get(Count.self) == nil)
	}

	@Test("ro_txn_get_returns_value_inserted_before_txn")
	func ro_txn_get_returns_value_inserted_before_txn() throws {
		var store = StoreDatabase()
		try store.insert(Count.self, owner: "owner", value: 42)
		let ro = store.read
		#expect(ro.get(Count.self) == 42)
	}

	@Test("ro_txn_with_returns_none_and_does_not_call_f_when_absent")
	func ro_txn_with_returns_none_and_does_not_call_f_when_absent() throws {
		let store = StoreDatabase()
		let ro = store.read
		var called = false
		let result: Void? = ro.with(
			Count.self,
			{ _ in
				called = true
			}
		)
		#expect(result == nil)
		#expect(!called)
	}

	@Test("ro_txn_with_returns_some_after_insert")
	func ro_txn_with_returns_some_after_insert() throws {
		var store = StoreDatabase()
		try store.insert(Count.self, owner: "owner", value: 4)
		let ro = store.read
		#expect(ro.with(Count.self, { v in v * 2 }) == 8)
	}

	@Test("ro_txn_table_get_returns_none_when_absent")
	func ro_txn_table_get_returns_none_when_absent() throws {
		let store = StoreDatabase()
		let ro = store.read

		#expect(ro.get(Items.self, key: "missing") == nil)
	}

	@Test("ro_txn_table_get_returns_value_inserted_before_txn")
	func ro_txn_table_get_returns_value_inserted_before_txn() throws {
		var store = StoreDatabase()
		try store.insert(Items.self, owner: "owner", key: "k", value: "val")
		let ro = store.read

		#expect(ro.get(Items.self, key: "k") == "val")
	}

	@Test("ro_txn_table_with_returns_none_and_does_not_call_f_when_absent")
	func ro_txn_table_with_returns_none_and_does_not_call_f_when_absent() throws {
		let store = StoreDatabase()
		let ro = store.read

		var called = false
		let result: Void? = ro.with(
			Items.self,
			key: "missing",
			{ _ in
				called = true
			}
		)
		#expect(result == nil)
		#expect(!called)
	}

	@Test("ro_txn_table_with_returns_some")
	func ro_txn_table_with_returns_some() throws {
		var store = StoreDatabase()
		try store.insert(Items.self, owner: "owner", key: "k", value: "val")
		let ro = store.read

		#expect(ro.with(Items.self, key: "k", { s in s.count }) == 3)
	}

	@Test("ro_txn_table_len_zero_when_empty")
	func ro_txn_table_len_zero_when_empty() throws {
		let store = StoreDatabase()
		let ro = store.read

		#expect(ro.count(Items.self) == 0)
	}

	@Test("ro_txn_table_len_reflects_pre_txn_inserts")
	func ro_txn_table_len_reflects_pre_txn_inserts() throws {
		var store = StoreDatabase()
		try store.insert(Items.self, owner: "owner", key: "a", value: "alpha")
		try store.insert(Items.self, owner: "owner", key: "b", value: "beta")
		let ro = store.read

		#expect(ro.count(Items.self) == 2)
	}

	@Test("ro_txn_table_is_empty_true_when_no_rows")
	func ro_txn_table_is_empty_true_when_no_rows() throws {
		let store = StoreDatabase()
		let ro = store.read

		#expect(ro.rows(Items.self).isEmpty)
	}

	@Test("ro_txn_table_is_empty_false_after_inserts")
	func ro_txn_table_is_empty_false_after_inserts() throws {
		var store = StoreDatabase()
		try store.insert(Items.self, owner: "owner", key: "k", value: "v")
		let ro = store.read

		#expect(!ro.rows(Items.self).isEmpty)
	}

	@Test("ro_txn_table_iter_empty")
	func ro_txn_table_iter_empty() throws {
		let store = StoreDatabase()
		let ro = store.read

		#expect(ro.rows(Items.self).count == 0)
	}

	@Test("ro_txn_table_iter_yields_pre_txn_rows")
	func ro_txn_table_iter_yields_pre_txn_rows() throws {
		var store = StoreDatabase()
		try store.insert(Items.self, owner: "owner", key: "a", value: "alpha")
		try store.insert(Items.self, owner: "owner", key: "b", value: "beta")
		let ro = store.read

		let items = ro.rows(Items.self)
		#expect(items == ["a": "alpha", "b": "beta"])
	}

	@Test("ro_txn_table_for_each_empty_calls_closure_zero_times")
	func ro_txn_table_for_each_empty_calls_closure_zero_times() throws {
		let store = StoreDatabase()
		let ro = store.read

		var count = 0
		ro.rows(Items.self).forEach({ _ in count += 1 })
		#expect(count == 0)
	}

	@Test("ro_txn_table_for_each_yields_pre_txn_rows")
	func ro_txn_table_for_each_yields_pre_txn_rows() throws {
		var store = StoreDatabase()
		try store.insert(Items.self, owner: "owner", key: "a", value: "alpha")
		try store.insert(Items.self, owner: "owner", key: "b", value: "beta")
		let ro = store.read
		var items: [String: String] = [:]
		for (key, value) in ro.rows(Items.self) { items[key] = value }
		#expect(items == ["a": "alpha", "b": "beta"])
	}

	@Test("ro_txn_table_iter_keys_cloned_empty")
	func ro_txn_table_iter_keys_cloned_empty() throws {
		let store = StoreDatabase()
		let ro = store.read

		let keys = Array(ro.rows(Items.self).keys)
		#expect(keys.isEmpty)
	}

	@Test("ro_txn_table_iter_keys_cloned_yields_pre_txn_keys")
	func ro_txn_table_iter_keys_cloned_yields_pre_txn_keys() throws {
		var store = StoreDatabase()
		try store.insert(Items.self, owner: "owner", key: "a", value: "alpha")
		try store.insert(Items.self, owner: "owner", key: "b", value: "beta")
		let ro = store.read

		var keys = Array(ro.rows(Items.self).keys)
		keys.sort()
		#expect(keys == ["a", "b"])
	}

	@Test("ro_txn_table_iter_values_cloned_empty")
	func ro_txn_table_iter_values_cloned_empty() throws {
		let store = StoreDatabase()
		let ro = store.read

		let values = Array(ro.rows(Items.self).values)
		#expect(values.isEmpty)
	}

	@Test("ro_txn_table_iter_values_cloned_yields_pre_txn_values")
	func ro_txn_table_iter_values_cloned_yields_pre_txn_values() throws {
		var store = StoreDatabase()
		try store.insert(Items.self, owner: "owner", key: "a", value: "alpha")
		try store.insert(Items.self, owner: "owner", key: "b", value: "beta")
		let ro = store.read

		var values = Array(ro.rows(Items.self).values)
		values.sort()
		#expect(values == ["alpha", "beta"])
	}

	@Test("commit_returns_ok")
	func commit_returns_ok() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(Count.self, value: 1)
			try txn.commit()
		}
	}

	@Test("txn_table_remove_then_commit_row_absent")
	func txn_table_remove_then_commit_row_absent() throws {
		var store = StoreDatabase()
		try store.insert(Items.self, owner: "owner", key: "k", value: "v")

		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.delete(Items.self, key: "k")
			try txn.commit()
		}

		#expect(store.read.get(Items.self, key: "k") == nil)
	}

	@Test("txn_table_clear_then_commit_empty")
	func txn_table_clear_then_commit_empty() throws {
		var store = StoreDatabase()
		try store.insert(Items.self, owner: "owner", key: "a", value: "1")
		try store.insert(Items.self, owner: "owner", key: "b", value: "2")

		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.clear(Items.self)
			try txn.commit()
		}

		#expect(store.read.rows(Items.self).isEmpty)
	}

	@Test("txn_singleton_remove_then_commit_absent")
	func txn_singleton_remove_then_commit_absent() throws {
		var store = StoreDatabase()
		try store.insert(Count.self, owner: "owner", value: 7)

		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.delete(Count.self)
			try txn.commit()
		}

		#expect(store.read.get(Count.self) == nil)
	}

	@Test("txn_singleton_with_mut_then_commit_visible")
	func txn_singleton_with_mut_then_commit_visible() throws {
		var store = StoreDatabase()
		try store.insert(Count.self, owner: "owner", value: 7)

		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.update(Count.self, { v in v += 1 })
			try txn.commit()
		}

		#expect(store.read.get(Count.self) == 8)
	}

	@Test("txn_singleton_with_mut_commits_atomically_with_other_writes")
	func txn_singleton_with_mut_commits_atomically_with_other_writes() throws {
		var store = StoreDatabase()
		try store.insert(Count.self, owner: "owner", value: 0)

		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.update(Count.self, { v in v = 1 })
			try txn.insert(Items.self, key: "k", value: "v")
			try txn.commit()
		}

		#expect(store.read.get(Count.self) == 1)
		#expect(store.read.get(Items.self, key: "k") == "v")
	}

	@Test("txn_singleton_with_mut_of_insert_in_same_txn_rolled_back_on_drop")
	func txn_singleton_with_mut_of_insert_in_same_txn_rolled_back_on_drop() throws {
		var store = StoreDatabase()
		do {
			try store.transaction(owner: "owner") { txn throws(StoreError) in
				try txn.insert(Count.self, value: 41)
				try txn.update(Count.self, { v in v += 1 })
			}
		}
		#expect(store.read.get(Count.self) == nil)
	}

	@Test("txn_singleton_with_mut_over_existing_rolled_back_on_drop")
	func txn_singleton_with_mut_over_existing_rolled_back_on_drop() throws {
		var store = StoreDatabase()
		try store.insert(Count.self, owner: "owner", value: 1)
		do {
			try store.transaction(owner: "owner") { txn throws(StoreError) in
				try txn.update(Count.self, { v in v += 1 })
			}
		}
		#expect(store.read.get(Count.self) == 1)
	}

	@Test("txn_singleton_with_mut_explicitly_rolled_back")
	func txn_singleton_with_mut_explicitly_rolled_back() throws {
		var store = StoreDatabase()
		try store.insert(Count.self, owner: "owner", value: 1)

		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.update(Count.self, { v in v += 1 })
			try txn.rollback()
		}

		#expect(store.read.get(Count.self) == 1)
	}

	@Test("txn_singleton_with_mut_after_rollback_sees_pre_txn_value")
	func txn_singleton_with_mut_after_rollback_sees_pre_txn_value() throws {
		var store = StoreDatabase()
		try store.insert(Count.self, owner: "owner", value: 1)
		do {
			try store.transaction(owner: "owner") { txn throws(StoreError) in
				try txn.update(Count.self, { v in v += 1 })
			}
		}

		try store.transaction(owner: "owner") { txn throws(StoreError) in
			var seen: UInt64?
			try txn.update(Count.self, { v in seen = v })
			#expect(seen == 1)
		}
	}

	@Test("txn_singleton_insert_rolled_back_on_drop")
	func txn_singleton_insert_rolled_back_on_drop() throws {
		var store = StoreDatabase()
		do {
			try store.transaction(owner: "owner") { txn throws(StoreError) in
				try txn.insert(Count.self, value: 42)
			}
		}
		#expect(store.read.get(Count.self) == nil)
	}

	@Test("txn_singleton_insert_over_existing_rolled_back_on_drop")
	func txn_singleton_insert_over_existing_rolled_back_on_drop() throws {
		var store = StoreDatabase()
		try store.insert(Count.self, owner: "owner", value: 1)
		do {
			try store.transaction(owner: "owner") { txn throws(StoreError) in
				try txn.insert(Count.self, value: 2)
			}
		}
		#expect(store.read.get(Count.self) == 1)
	}

	@Test("txn_singleton_remove_rolled_back_on_drop")
	func txn_singleton_remove_rolled_back_on_drop() throws {
		var store = StoreDatabase()
		try store.insert(Count.self, owner: "owner", value: 7)
		do {
			try store.transaction(owner: "owner") { txn throws(StoreError) in
				try txn.delete(Count.self)
			}
		}
		#expect(store.read.get(Count.self) == 7)
	}

	@Test("txn_table_insert_rolled_back_on_drop")
	func txn_table_insert_rolled_back_on_drop() throws {
		var store = StoreDatabase()
		do {
			try store.transaction(owner: "owner") { txn throws(StoreError) in
				try txn.insert(Items.self, key: "k", value: "v")
			}
		}
		#expect(store.read.get(Items.self, key: "k") == nil)
	}

	@Test("txn_table_insert_over_existing_rolled_back_on_drop")
	func txn_table_insert_over_existing_rolled_back_on_drop() throws {
		var store = StoreDatabase()
		try store.insert(Items.self, owner: "owner", key: "k", value: "orig")
		do {
			try store.transaction(owner: "owner") { txn throws(StoreError) in
				try txn.insert(Items.self, key: "k", value: "new")
			}
		}
		#expect(store.read.get(Items.self, key: "k") == "orig")
	}

	@Test("txn_table_mutate_rolled_back_on_drop")
	func txn_table_mutate_rolled_back_on_drop() throws {
		var store = StoreDatabase()
		try store.insert(Items.self, owner: "owner", key: "k", value: "orig")
		do {
			try store.transaction(owner: "owner") { txn throws(StoreError) in
				try txn.update(Items.self, key: "k", { v in v = "new" })
			}
		}
		#expect(store.read.get(Items.self, key: "k") == "orig")
	}

	@Test("txn_table_remove_rolled_back_on_drop")
	func txn_table_remove_rolled_back_on_drop() throws {
		var store = StoreDatabase()
		try store.insert(Items.self, owner: "owner", key: "k", value: "v")
		do {
			try store.transaction(owner: "owner") { txn throws(StoreError) in
				try txn.delete(Items.self, key: "k")
			}
		}
		#expect(store.read.get(Items.self, key: "k") == "v")
	}

	@Test("txn_table_clear_rolled_back_on_drop")
	func txn_table_clear_rolled_back_on_drop() throws {
		var store = StoreDatabase()
		try store.insert(Items.self, owner: "owner", key: "a", value: "1")
		try store.insert(Items.self, owner: "owner", key: "b", value: "2")
		do {
			try store.transaction(owner: "owner") { txn throws(StoreError) in
				try txn.clear(Items.self)
			}
		}
		#expect(store.read.count(Items.self) == 2)
	}

	@Test("txn_multiple_writes_all_visible_after_commit")
	func txn_multiple_writes_all_visible_after_commit() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(Count.self, value: 1)
			try txn.insert(Items.self, key: "k", value: "v")
			try txn.insert(Counters.self, key: 9, value: 99)
			try txn.commit()
		}

		#expect(store.read.get(Count.self) == 1)
		#expect(store.read.get(Items.self, key: "k") == "v")
		#expect(store.read.get(Counters.self, key: 9) == 99)
	}

	@Test("txn_multiple_writes_none_visible_after_rollback")
	func txn_multiple_writes_none_visible_after_rollback() throws {
		var store = StoreDatabase()
		do {
			try store.transaction(owner: "owner") { txn throws(StoreError) in
				try txn.insert(Count.self, value: 1)
				try txn.insert(Items.self, key: "k", value: "v")
				try txn.insert(Counters.self, key: 9, value: 99)
			}
		}
		#expect(store.read.get(Count.self) == nil)
		#expect(store.read.get(Items.self, key: "k") == nil)
		#expect(store.read.get(Counters.self, key: 9) == nil)
	}

	@Test("txn_mixed_insert_and_remove_commit_consistent")
	func txn_mixed_insert_and_remove_commit_consistent() throws {
		var store = StoreDatabase()
		try store.insert(Items.self, owner: "owner", key: "keep", value: "old")
		try store.insert(Items.self, owner: "owner", key: "drop", value: "bye")

		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(Items.self, key: "keep", value: "new")
			try txn.delete(Items.self, key: "drop")
			try txn.insert(Items.self, key: "add", value: "hi")
			try txn.commit()
		}

		#expect(store.read.get(Items.self, key: "keep") == "new")
		#expect(store.read.get(Items.self, key: "drop") == nil)
		#expect(store.read.get(Items.self, key: "add") == "hi")
	}

	@Test("store_usable_after_rollback")
	func store_usable_after_rollback() throws {
		var store = StoreDatabase()
		do {
			try store.transaction(owner: "owner") { txn throws(StoreError) in
				try txn.insert(Count.self, value: 5)
			}
		}
		#expect(store.read.get(Count.self) == nil)

		try store.insert(Count.self, owner: "owner", value: 9)
		#expect(store.read.get(Count.self) == 9)
	}

	@Test("try_begin_transaction_succeeds_after_rollback")
	func try_begin_transaction_succeeds_after_rollback() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(Count.self, value: 1)
		}
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			#expect(txn.read.get(Count.self) == nil)
		}
	}

	@Test("new_txn_after_rollback_sees_committed_value")
	func new_txn_after_rollback_sees_committed_value() throws {
		var store = StoreDatabase()
		try store.insert(Count.self, owner: "owner", value: 1)
		do {
			try store.transaction(owner: "owner") { txn throws(StoreError) in
				try txn.insert(Count.self, value: 2)
			}
		}
		try store.transaction(owner: "owner") { txn2 throws(StoreError) in
			#expect(txn2.read.get(Count.self) == 1)
		}
	}

	@Test("panic_in_transaction_rolls_back")
	func panic_in_transaction_rolls_back() throws {
		var store = StoreDatabase()
		try store.insert(Count.self, owner: "owner", value: 1)
		#expect(throws: StoreError.transactionFailed) {
			try store.transaction(owner: "owner") { txn throws(StoreError) in
				try txn.insert(Count.self, value: 99)
				throw .transactionFailed
			}
		}
		#expect(store.read.get(Count.self) == 1)
	}

	@Test("panic_in_with_mut_rolls_back")
	func panic_in_with_mut_rolls_back() throws {
		var store = StoreDatabase()
		try store.insert(Items.self, owner: "owner", key: "k", value: "a")
		#expect(throws: StoreError.transactionFailed) {
			try store.transaction(owner: "owner") { txn throws(StoreError) in
				try txn.update(Items.self, key: "k") { value throws(StoreError) in
					value = "b"
					throw .transactionFailed
				}
			}
		}
		#expect(store.read.get(Items.self, key: "k") == "a")
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			#expect(txn.read.get(Items.self, key: "k") == "a")
		}
	}

	@Test("store_recovers_after_panicked_transaction")
	func store_recovers_after_panicked_transaction() throws {
		var store = StoreDatabase()
		#expect(throws: StoreError.transactionFailed) {
			try store.transaction(owner: "owner") { txn throws(StoreError) in
				try txn.insert(Count.self, value: 5)
				throw .transactionFailed
			}
		}
		try store.insert(Count.self, owner: "owner", value: 7)
		#expect(store.read.get(Count.self) == 7)
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(Count.self, value: 8)
			try txn.commit()
		}
		#expect(store.read.get(Count.self) == 8)
	}

	@Test("early_return_in_transaction_rolls_back")
	func early_return_in_transaction_rolls_back() throws {
		var store = StoreDatabase()
		try store.insert(Count.self, owner: "owner", value: 1)
		for fail in [true, false] {
			try store.transaction(owner: "owner") { txn throws(StoreError) in
				try txn.insert(Count.self, value: 50)
				if fail { return }
				try txn.commit()
			}
			#expect(store.read.get(Count.self) == (fail ? 1 : 50))
		}
	}

	@Test("singleton_three_commits_same_key_latest_wins")
	func singleton_three_commits_same_key_latest_wins() throws {
		var store = StoreDatabase()

		for v: UInt64 in [10, 20, 30] {
			try store.transaction(owner: "owner") { txn throws(StoreError) in
				try txn.insert(Count.self, value: v)
				try txn.commit()
			}

			#expect(store.read.get(Count.self) == v)
		}
		#expect(store.read.get(Count.self) == 30)
	}

	@Test("table_three_commits_same_key_latest_wins")
	func table_three_commits_same_key_latest_wins() throws {
		var store = StoreDatabase()

		for v in ["one", "two", "three"] {
			try store.transaction(owner: "owner") { txn throws(StoreError) in
				try txn.insert(Items.self, key: "k", value: v)
				try txn.commit()
			}

			#expect(store.read.get(Items.self, key: "k") == v)
		}
		#expect(store.read.get(Items.self, key: "k") == "three")
	}

	@Test("singleton_many_commits_same_key")
	func singleton_many_commits_same_key() throws {
		var store = StoreDatabase()
		for v in UInt64(0)..<10 {
			try store.transaction(owner: "owner") { txn throws(StoreError) in
				try txn.insert(Count.self, value: v)
				try txn.commit()
			}
		}
		#expect(store.read.get(Count.self) == 9)
	}

	@Test("singleton_rollback_after_two_commits_keeps_committed")
	func singleton_rollback_after_two_commits_keeps_committed() throws {
		var store = StoreDatabase()

		try store.insert(Count.self, owner: "owner", value: 1)

		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(Count.self, value: 2)
			try txn.commit()
		}
		do {
			try store.transaction(owner: "owner") { txn throws(StoreError) in
				try txn.insert(Count.self, value: 3)
			}
		}
		#expect(store.read.get(Count.self) == 2)

		try store.transaction(owner: "owner") { txn throws(StoreError) in
			#expect(txn.read.get(Count.self) == 2)
		}
	}

	@Test("table_rollback_after_two_commits_keeps_committed")
	func table_rollback_after_two_commits_keeps_committed() throws {
		var store = StoreDatabase()
		try store.insert(Items.self, owner: "owner", key: "k", value: "v1")
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(Items.self, key: "k", value: "v2")
			try txn.commit()
		}
		do {
			try store.transaction(owner: "owner") { txn throws(StoreError) in
				try txn.insert(Items.self, key: "k", value: "v3")
			}
		}
		#expect(store.read.get(Items.self, key: "k") == "v2")
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			#expect(txn.read.get(Items.self, key: "k") == "v2")
		}
	}

	@Test("raw_insert_then_txn_overwrite_commit_visible_raw")
	func raw_insert_then_txn_overwrite_commit_visible_raw() throws {
		var store = StoreDatabase()
		try store.insert(Count.self, owner: "owner", value: 1)
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(Count.self, value: 2)
			try txn.commit()
		}

		#expect(store.read.get(Count.self) == 2)
	}

	@Test("raw_insert_then_txn_overwrite_rollback_keeps_raw")
	func raw_insert_then_txn_overwrite_rollback_keeps_raw() throws {
		var store = StoreDatabase()
		try store.insert(Count.self, owner: "owner", value: 1)
		do {
			try store.transaction(owner: "owner") { txn throws(StoreError) in
				try txn.insert(Count.self, value: 2)
			}
		}
		#expect(store.read.get(Count.self) == 1)
	}

	@Test("txn_commit_then_raw_overwrite_then_txn_read")
	func txn_commit_then_raw_overwrite_then_txn_read() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(Count.self, value: 1)
			try txn.commit()
		}

		try store.insert(Count.self, owner: "owner", value: 2)
		#expect(store.read.get(Count.self) == 2)

		try store.transaction(owner: "owner") { txn throws(StoreError) in
			#expect(txn.read.get(Count.self) == 2)
		}
	}

	@Test("raw_table_remove_then_txn_reinsert_commit")
	func raw_table_remove_then_txn_reinsert_commit() throws {
		var store = StoreDatabase()
		try store.insert(Items.self, owner: "owner", key: "k", value: "v")
		try store.delete(Items.self, owner: "owner", key: "k")
		#expect(store.read.get(Items.self, key: "k") == nil)

		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(Items.self, key: "k", value: "again")
			try txn.commit()
		}

		#expect(store.read.get(Items.self, key: "k") == "again")
	}

	@Test("interleave_raw_and_txn_different_keys")
	func interleave_raw_and_txn_different_keys() throws {
		var store = StoreDatabase()
		try store.insert(Items.self, owner: "owner", key: "a", value: "A")

		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(Items.self, key: "b", value: "B")
			try txn.commit()
		}

		#expect(store.read.get(Items.self, key: "a") == "A")
		#expect(store.read.get(Items.self, key: "b") == "B")
		do {
			try store.transaction(owner: "owner") { txn throws(StoreError) in
				try txn.delete(Items.self, key: "a")
				try txn.insert(Items.self, key: "c", value: "C")
			}
		}
		#expect(store.read.get(Items.self, key: "a") == "A")
		#expect(store.read.get(Items.self, key: "c") == nil)
	}

	@Test("txn_len_unchanged_after_removing_absent_key")
	func txn_len_unchanged_after_removing_absent_key() throws {
		var store = StoreDatabase()
		try store.insert(Items.self, owner: "owner", key: "a", value: "1")
		try store.insert(Items.self, owner: "owner", key: "b", value: "2")

		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.delete(Items.self, key: "zzz")
			#expect(txn.read.count(Items.self) == 2)
		}
	}

	@Test("txn_is_empty_false_after_removing_absent_key")
	func txn_is_empty_false_after_removing_absent_key() throws {
		var store = StoreDatabase()
		try store.insert(Items.self, owner: "owner", key: "a", value: "1")

		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.delete(Items.self, key: "zzz")
			#expect(!txn.read.rows(Items.self).isEmpty)
		}
	}

	@Test("txn_len_after_removing_several_absent_keys")
	func txn_len_after_removing_several_absent_keys() throws {
		var store = StoreDatabase()
		try store.insert(Items.self, owner: "owner", key: "a", value: "1")

		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.delete(Items.self, key: "x")
			try txn.delete(Items.self, key: "y")
			try txn.delete(Items.self, key: "z")
			#expect(txn.read.count(Items.self) == 1)
		}
	}

	@Test("txn_len_reflects_mixed_insert_remove")
	func txn_len_reflects_mixed_insert_remove() throws {
		var store = StoreDatabase()
		try store.insert(Items.self, owner: "owner", key: "a", value: "1")
		try store.insert(Items.self, owner: "owner", key: "b", value: "2")
		try store.insert(Items.self, owner: "owner", key: "c", value: "3")

		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.delete(Items.self, key: "b")
			try txn.insert(Items.self, key: "d", value: "4")
			#expect(txn.read.count(Items.self) == 3)
		}
	}

	@Test("txn_iter_reflects_committed_plus_pending_minus_removed")
	func txn_iter_reflects_committed_plus_pending_minus_removed() throws {
		var store = StoreDatabase()
		try store.insert(Items.self, owner: "owner", key: "a", value: "1")
		try store.insert(Items.self, owner: "owner", key: "b", value: "2")
		try store.insert(Items.self, owner: "owner", key: "c", value: "3")

		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.delete(Items.self, key: "b")
			try txn.insert(Items.self, key: "d", value: "4")

			var keys = Array(txn.read.rows(Items.self).keys)
			keys.sort()
			#expect(keys == ["a", "c", "d"])
		}
	}

	@Test("txn_clear_then_insert_len_and_iter")
	func txn_clear_then_insert_len_and_iter() throws {
		var store = StoreDatabase()
		try store.insert(Items.self, owner: "owner", key: "a", value: "1")
		try store.insert(Items.self, owner: "owner", key: "b", value: "2")

		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.clear(Items.self)
			try txn.insert(Items.self, key: "x", value: "9")

			#expect(txn.read.count(Items.self) == 1)
			let keys = Array(txn.read.rows(Items.self).keys)
			#expect(keys == ["x"])
		}
	}

	@Test("txn_is_empty_after_clear")
	func txn_is_empty_after_clear() throws {
		var store = StoreDatabase()
		try store.insert(Items.self, owner: "owner", key: "a", value: "1")
		try store.insert(Items.self, owner: "owner", key: "b", value: "2")

		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.clear(Items.self)
			#expect(txn.read.rows(Items.self).isEmpty)
			#expect(txn.read.count(Items.self) == 0)
		}
	}

	@Test("txn_mutate_committed_value_commit_persists")
	func txn_mutate_committed_value_commit_persists() throws {
		var store = StoreDatabase()
		try store.insert(Items.self, owner: "owner", key: "k", value: "orig")

		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.update(Items.self, key: "k", { v in v.append("!") })
			try txn.commit()
		}

		#expect(store.read.get(Items.self, key: "k") == "orig!")
	}

	@Test("txn_iter_mut_committed_values_commit_persists")
	func txn_iter_mut_committed_values_commit_persists() throws {
		var store = StoreDatabase()
		try store.insert(Items.self, owner: "owner", key: "a", value: "x")
		try store.insert(Items.self, owner: "owner", key: "b", value: "y")
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.updateEach(Items.self) { _, value in
				value.append("!")
				return true
			}
			try txn.updateEach(Items.self) { _, value in
				value.append("!")
				return true
			}
			try txn.commit()
		}
		#expect(store.read.rows(Items.self) == ["a": "x!!", "b": "y!!"])
	}

	@Test("ro_txn_after_commit_sees_committed")
	func ro_txn_after_commit_sees_committed() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(Count.self, value: 7)
			try txn.commit()
		}

		let ro = store.read
		#expect(ro.get(Count.self) == 7)
	}

	@Test("ro_txn_after_rollback_sees_pre_txn")
	func ro_txn_after_rollback_sees_pre_txn() throws {
		var store = StoreDatabase()
		try store.insert(Count.self, owner: "owner", value: 1)
		do {
			try store.transaction(owner: "owner") { txn throws(StoreError) in
				try txn.insert(Count.self, value: 2)
			}
		}
		let ro = store.read
		#expect(ro.get(Count.self) == 1)
	}

	@Test("ro_txn_after_multiple_commits_sees_latest")
	func ro_txn_after_multiple_commits_sees_latest() throws {
		var store = StoreDatabase()
		for v: UInt64 in [10, 20, 30] {
			try store.transaction(owner: "owner") { txn throws(StoreError) in
				try txn.insert(Count.self, value: v)
				try txn.commit()
			}
		}
		let ro = store.read
		#expect(ro.get(Count.self) == 30)
	}
}
