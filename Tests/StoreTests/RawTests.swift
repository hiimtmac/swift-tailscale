// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from ts_kv_store at b44db0da2dc2cc4becd58d1337e81267cf426e17.

import Testing

@testable import Store

@Suite("ts_kv_store::raw::test")
struct RawTests {
	@Test("get_returns_none_when_absent")
	func get_returns_none_when_absent() throws {
		let store = StoreDatabase()
		#expect(store.read.get(Count.self) == nil)
	}

	@Test("get_returns_value_after_insert")
	func get_returns_value_after_insert() throws {
		var store = StoreDatabase()
		try store.insert(Count.self, owner: "owner", value: 42)
		#expect(store.read.get(Count.self) == 42)
	}

	@Test("get_returns_none_after_remove")
	func get_returns_none_after_remove() throws {
		var store = StoreDatabase()
		try store.insert(Count.self, owner: "owner", value: 1)
		try store.delete(Count.self, owner: "owner")
		#expect(store.read.get(Count.self) == nil)
	}

	@Test("get_ref_singleton")
	func get_ref_singleton() throws {
		let staticLabel: UInt64 = 99
		var store = StoreDatabase()
		try store.insert(Label.self, owner: "owner", value: staticLabel)
		#expect(store.read.get(Label.self) == 99)
	}

	@Test("with_returns_none_and_does_not_call_f_when_absent")
	func with_returns_none_and_does_not_call_f_when_absent() throws {
		let store = StoreDatabase()
		var called = false
		let result: Void? = store.read.with(
			Count.self,
			{ _ in
				called = true
			}
		)
		#expect(result == nil)
		#expect(!called)
	}

	@Test("with_returns_result_of_f")
	func with_returns_result_of_f() throws {
		var store = StoreDatabase()
		try store.insert(Count.self, owner: "owner", value: 5)
		#expect(store.read.with(Count.self, { v in v * 2 }) == 10)
	}

	@Test("get_arc_singleton_shares_allocation")
	func get_arc_singleton_shares_allocation() throws {
		var store = StoreDatabase()
		let arc = SharedText("hello")
		try store.insert(Shared.self, owner: "owner", value: arc)
		let got = try #require(store.read.get(Shared.self))
		#expect(got.value == "hello")
		#expect(arc === got)
	}

	@Test("with_mut_returns_none_and_does_not_call_f_when_absent")
	func with_mut_returns_none_and_does_not_call_f_when_absent() throws {
		var store = StoreDatabase()
		var called = false
		let result: Void? = try store.update(
			Count.self,
			owner: "owner",
			{ _ in
				called = true
			}
		)
		#expect(result == nil)
		#expect(!called)
	}

	@Test("with_mut_does_not_insert_when_absent")
	func with_mut_does_not_insert_when_absent() throws {
		var store = StoreDatabase()
		try store.update(Count.self, owner: "owner", { v in v = 7 })
		#expect(store.read.get(Count.self) == nil)
	}

	@Test("with_mut_passes_current_value")
	func with_mut_passes_current_value() throws {
		var store = StoreDatabase()
		try store.insert(Count.self, owner: "owner", value: 5)
		var seen: UInt64?
		try store.update(Count.self, owner: "owner", { v in seen = v })
		#expect(seen == 5)
	}

	@Test("with_mut_returns_result_of_f")
	func with_mut_returns_result_of_f() throws {
		var store = StoreDatabase()
		try store.insert(Count.self, owner: "owner", value: 5)
		#expect(try store.update(Count.self, owner: "owner", { v in v * 2 }) == 10)
	}

	@Test("with_mut_mutates_existing_value")
	func with_mut_mutates_existing_value() throws {
		var store = StoreDatabase()
		try store.insert(Count.self, owner: "owner", value: 5)
		try store.update(Count.self, owner: "owner", { v in v *= 2 })
		#expect(store.read.get(Count.self) == 10)
	}

	@Test("with_mut_sees_previous_with_mut")
	func with_mut_sees_previous_with_mut() throws {
		var store = StoreDatabase()
		try store.insert(Count.self, owner: "owner", value: 0)
		try store.update(Count.self, owner: "owner", { v in v += 1 })
		try store.update(Count.self, owner: "owner", { v in v += 1 })
		try store.update(Count.self, owner: "owner", { v in v += 1 })
		#expect(store.read.get(Count.self) == 3)
	}

	@Test("with_mut_returns_none_after_remove")
	func with_mut_returns_none_after_remove() throws {
		var store = StoreDatabase()
		try store.insert(Count.self, owner: "owner", value: 5)
		try store.delete(Count.self, owner: "owner")
		var called = false
		let result: Void? = try store.update(Count.self, owner: "owner", { _ in called = true })
		#expect(result == nil)
		#expect(!called)
		#expect(store.read.get(Count.self) == nil)
	}

	@Test("with_mut_box_singleton")
	func with_mut_box_singleton() throws {
		var store = StoreDatabase()
		try store.insert(Boxed.self, owner: "owner", value: "hello")
		try store.update(Boxed.self, owner: "owner", { v in v.append("!") })
		#expect(store.read.get(Boxed.self) == "hello!")
	}

	@Test("with_mut_arc_singleton")
	func with_mut_arc_singleton() throws {
		var store = StoreDatabase()
		try store.insert(Shared.self, owner: "owner", value: SharedText("hello"))
		try store.update(Shared.self, owner: "owner") { v in v = SharedText(v.value + "!") }
		#expect(store.read.get(Shared.self)?.value == "hello!")
	}

	@Test("with_mut_ref_singleton")
	func with_mut_ref_singleton() throws {
		let oldLabel: UInt64 = 1
		let newLabel: UInt64 = 2
		var store = StoreDatabase()
		try store.insert(Label.self, owner: "owner", value: oldLabel)
		try store.update(
			Label.self,
			owner: "owner",
			{ v in
				#expect(v == 1)
				v = newLabel
			}
		)
		#expect(store.read.get(Label.self) == 2)
	}

	@Test("with_mut_wrong_owner_panics")
	func with_mut_wrong_owner_panics() throws {
		var store = StoreDatabase()
		try store.insert(Count.self, owner: "owner", value: 1)
		#if DEBUG
			#expect(throws: StoreError.ownershipViolation) {
				try store.update(Count.self, owner: "other", { v in v = 2 })
			}
		#else
			try store.update(Count.self, owner: "other", { v in v = 2 })
		#endif
	}

	@Test("remove_makes_entry_absent")
	func remove_makes_entry_absent() throws {
		var store = StoreDatabase()
		try store.insert(Count.self, owner: "owner", value: 1)
		try store.delete(Count.self, owner: "owner")
		#expect(store.read.get(Count.self) == nil)
	}

	@Test("singleton_insert_wrong_owner_panics")
	func singleton_insert_wrong_owner_panics() throws {
		var store = StoreDatabase()
		try store.insert(Count.self, owner: "owner", value: 1)
		#if DEBUG
			#expect(throws: StoreError.ownershipViolation) {
				try store.insert(Count.self, owner: "other", value: 2)
			}
		#else
			try store.insert(Count.self, owner: "other", value: 2)
		#endif
	}

	@Test("singleton_remove_wrong_owner_panics")
	func singleton_remove_wrong_owner_panics() throws {
		var store = StoreDatabase()
		try store.insert(Count.self, owner: "owner", value: 1)
		#if DEBUG
			#expect(throws: StoreError.ownershipViolation) {
				try store.delete(Count.self, owner: "other")
			}
		#else
			try store.delete(Count.self, owner: "other")
		#endif
	}

	@Test("table_get_returns_none_when_absent")
	func table_get_returns_none_when_absent() throws {
		let store = StoreDatabase()
		#expect(store.read.get(Items.self, key: "missing") == nil)
	}

	@Test("table_get_returns_value_after_insert")
	func table_get_returns_value_after_insert() throws {
		var store = StoreDatabase()
		try store.insert(Items.self, owner: "owner", key: "k", value: "val")
		#expect(store.read.get(Items.self, key: "k") == "val")
	}

	@Test("table_get_with_borrow_type")
	func table_get_with_borrow_type() throws {
		var store = StoreDatabase()
		try store.insert(Counters.self, owner: "owner", key: 42, value: 100)
		#expect(store.read.get(Counters.self, key: 42) == 100)
	}

	@Test("table_with_returns_none_and_does_not_call_f_when_absent")
	func table_with_returns_none_and_does_not_call_f_when_absent() throws {
		let store = StoreDatabase()
		var called = false
		let result: Void? = store.read.with(
			Items.self,
			key: "missing",
			{ _ in
				called = true
			}
		)
		#expect(result == nil)
		#expect(!called)
	}

	@Test("table_with_returns_some_after_insert")
	func table_with_returns_some_after_insert() throws {
		var store = StoreDatabase()
		try store.insert(Items.self, owner: "owner", key: "k", value: "val")
		#expect(store.read.with(Items.self, key: "k", { s in s.count }) == 3)
	}

	@Test("table_mutate_returns_none_when_absent")
	func table_mutate_returns_none_when_absent() throws {
		var store = StoreDatabase()
		#expect(try store.update(Items.self, owner: "owner", key: "missing", { v in v.count }) == nil)
	}

	@Test("table_mutate_modifies_value")
	func table_mutate_modifies_value() throws {
		var store = StoreDatabase()
		try store.insert(Items.self, owner: "owner", key: "k", value: "hello")
		try store.update(Items.self, owner: "owner", key: "k", { v in v.append("!") })!
		#expect(store.read.get(Items.self, key: "k") == "hello!")
	}

	@Test("table_remove_makes_get_return_none")
	func table_remove_makes_get_return_none() throws {
		var store = StoreDatabase()
		try store.insert(Items.self, owner: "owner", key: "k", value: "v")
		try store.delete(Items.self, owner: "owner", key: "k")
		#expect(store.read.get(Items.self, key: "k") == nil)
	}

	@Test("table_clear_removes_all_rows")
	func table_clear_removes_all_rows() throws {
		var store = StoreDatabase()

		try store.insert(Items.self, owner: "owner", key: "a", value: "alpha")
		try store.insert(Items.self, owner: "owner", key: "b", value: "beta")
		try store.insert(Items.self, owner: "owner", key: "c", value: "gamma")
		try store.clear(Items.self, owner: "owner")
		#expect(store.read.rows(Items.self).isEmpty)
	}

	@Test("table_clear_preserves_ownership")
	func table_clear_preserves_ownership() throws {
		var store = StoreDatabase()
		try store.insert(Items.self, owner: "owner", key: "k", value: "v")
		try store.clear(Items.self, owner: "owner")

		try store.insert(Items.self, owner: "owner", key: "k2", value: "v2")
		#expect(store.read.get(Items.self, key: "k2") == "v2")
	}

	@Test("table_is_empty_on_fresh_store")
	func table_is_empty_on_fresh_store() throws {
		let store = StoreDatabase()
		#expect(store.read.rows(Items.self).isEmpty)
	}

	@Test("table_len_zero_on_fresh_store")
	func table_len_zero_on_fresh_store() throws {
		let store = StoreDatabase()
		#expect(store.read.count(Items.self) == 0)
	}

	@Test("table_len_increases_with_inserts")
	func table_len_increases_with_inserts() throws {
		var store = StoreDatabase()

		try store.insert(Items.self, owner: "owner", key: "a", value: "alpha")
		try store.insert(Items.self, owner: "owner", key: "b", value: "beta")
		try store.insert(Items.self, owner: "owner", key: "c", value: "gamma")
		#expect(store.read.count(Items.self) == 3)
	}

	@Test("table_len_decreases_after_remove")
	func table_len_decreases_after_remove() throws {
		var store = StoreDatabase()

		try store.insert(Items.self, owner: "owner", key: "a", value: "alpha")
		try store.insert(Items.self, owner: "owner", key: "b", value: "beta")
		try store.delete(Items.self, owner: "owner", key: "a")
		#expect(store.read.count(Items.self) == 1)
	}

	@Test("table_is_empty_false_after_insert")
	func table_is_empty_false_after_insert() throws {
		var store = StoreDatabase()
		try store.insert(Items.self, owner: "owner", key: "k", value: "v")
		#expect(!store.read.rows(Items.self).isEmpty)
	}

	@Test("table_iter_empty_on_fresh_store")
	func table_iter_empty_on_fresh_store() throws {
		let store = StoreDatabase()

		let items = store.read.rows(Items.self)
		#expect(items.isEmpty)
	}

	@Test("table_iter_yields_all_rows")
	func table_iter_yields_all_rows() throws {
		var store = StoreDatabase()

		try store.insert(Items.self, owner: "owner", key: "a", value: "alpha")
		try store.insert(Items.self, owner: "owner", key: "b", value: "beta")
		let items = store.read.rows(Items.self)
		#expect(items == ["a": "alpha", "b": "beta"])
	}

	@Test("table_iter_reflects_mutations")
	func table_iter_reflects_mutations() throws {
		var store = StoreDatabase()

		try store.insert(Items.self, owner: "owner", key: "k", value: "v1")
		try store.update(
			Items.self,
			owner: "owner",
			key: "k",
			{ v in
				v.removeAll()
				v.append("v2")
			}
		)!
		let items = store.read.rows(Items.self)
		#expect(items == ["k": "v2"])
	}

	@Test("table_for_each_empty_calls_closure_zero_times")
	func table_for_each_empty_calls_closure_zero_times() throws {
		let store = StoreDatabase()

		var count = 0
		store.read.rows(Items.self).forEach({ _ in count += 1 })
		#expect(count == 0)
	}

	@Test("table_for_each_yields_all_rows")
	func table_for_each_yields_all_rows() throws {
		var store = StoreDatabase()
		try store.insert(Items.self, owner: "owner", key: "a", value: "alpha")
		try store.insert(Items.self, owner: "owner", key: "b", value: "beta")
		var items: [String: String] = [:]
		for (key, value) in store.read.rows(Items.self) { items[key] = value }
		#expect(items == ["a": "alpha", "b": "beta"])
	}

	@Test("table_with_iter_mut_modifies_values")
	func table_with_iter_mut_modifies_values() throws {
		var store = StoreDatabase()
		try store.insert(Items.self, owner: "owner", key: "k", value: "hello")
		try store.updateEach(Items.self, owner: "owner") { _, value in
			value.append("!")
			return false
		}
		#expect(store.read.get(Items.self, key: "k") == "hello!")
	}

	@Test("table_with_iter_mut_empty_yields_none")
	func table_with_iter_mut_empty_yields_none() throws {
		var store = StoreDatabase()
		let count = try store.updateEach(Items.self, owner: "owner") { _, _ in
			Issue.record("Empty iterator invoked callback")
			return true
		}
		#expect(count == 0)
	}

	@Test("table_with_iter_mut_visits_all_rows")
	func table_with_iter_mut_visits_all_rows() throws {
		var store = StoreDatabase()
		try store.insert(Items.self, owner: "owner", key: "a", value: "x")
		try store.insert(Items.self, owner: "owner", key: "b", value: "y")
		try store.insert(Items.self, owner: "owner", key: "c", value: "z")
		try store.updateEach(Items.self, owner: "owner") { _, value in
			value.append("!")
			return true
		}
		#expect(store.read.get(Items.self, key: "a") == "x!")
		#expect(store.read.get(Items.self, key: "b") == "y!")
		#expect(store.read.get(Items.self, key: "c") == "z!")
	}

	@Test("table_iter_keys_cloned_empty")
	func table_iter_keys_cloned_empty() throws {
		let store = StoreDatabase()

		let keys = store.read.rows(Items.self).keys
		#expect(keys.isEmpty)
	}

	@Test("table_iter_keys_cloned_yields_all_keys")
	func table_iter_keys_cloned_yields_all_keys() throws {
		var store = StoreDatabase()

		try store.insert(Items.self, owner: "owner", key: "a", value: "alpha")
		try store.insert(Items.self, owner: "owner", key: "b", value: "beta")
		var keys = Array(store.read.rows(Items.self).keys)
		keys.sort()
		#expect(keys == ["a", "b"])
	}

	@Test("table_iter_values_cloned_empty")
	func table_iter_values_cloned_empty() throws {
		let store = StoreDatabase()

		let values = store.read.rows(Items.self).values
		#expect(values.isEmpty)
	}

	@Test("table_iter_values_cloned_yields_all_values")
	func table_iter_values_cloned_yields_all_values() throws {
		var store = StoreDatabase()

		try store.insert(Items.self, owner: "owner", key: "a", value: "alpha")
		try store.insert(Items.self, owner: "owner", key: "b", value: "beta")
		var values = Array(store.read.rows(Items.self).values)
		values.sort()
		#expect(values == ["alpha", "beta"])
	}

	@Test("table_insert_wrong_owner_panics")
	func table_insert_wrong_owner_panics() throws {
		var store = StoreDatabase()
		#if DEBUG
			#expect(throws: StoreError.ownershipViolation) {
				try store.insert(Items.self, owner: "other", key: "k", value: "v")
			}
		#else
			try store.insert(Items.self, owner: "other", key: "k", value: "v")
		#endif
	}

	@Test("table_mutate_wrong_owner_panics")
	func table_mutate_wrong_owner_panics() throws {
		var store = StoreDatabase()
		#if DEBUG
			#expect(throws: StoreError.ownershipViolation) {
				try store.update(Items.self, owner: "other", key: "k", { v in v.count })
			}
		#else
			try store.update(Items.self, owner: "other", key: "k", { v in v.count })
		#endif
	}

	@Test("table_remove_wrong_owner_panics")
	func table_remove_wrong_owner_panics() throws {
		var store = StoreDatabase()
		#if DEBUG
			#expect(throws: StoreError.ownershipViolation) {
				try store.delete(Items.self, owner: "other", key: "k")
			}
		#else
			try store.delete(Items.self, owner: "other", key: "k")
		#endif
	}

	@Test("table_clear_wrong_owner_panics")
	func table_clear_wrong_owner_panics() throws {
		var store = StoreDatabase()
		#if DEBUG
			#expect(throws: StoreError.ownershipViolation) { try store.clear(Items.self, owner: "other") }
		#else
			try store.clear(Items.self, owner: "other")
		#endif
	}

	@Test("table_remove_used_in_statement_position")
	func table_remove_used_in_statement_position() throws {
		var store = StoreDatabase()
		try store.insert(Items.self, owner: "owner", key: "k", value: "v")
		try store.delete(Items.self, owner: "owner", key: "k")
		#expect(store.read.get(Items.self, key: "k") == nil)
	}
}
