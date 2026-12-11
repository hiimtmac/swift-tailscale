// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from ts_kv_store at b44db0da2dc2cc4becd58d1337e81267cf426e17.

import Testing

@testable import Store

// The Rust two-slot MVCC representation is replaced by copy-on-write snapshots.
// These tests retain its values and visibility/rollback assertions, without reproducing slot layout.
struct StorageTests {
	@Test("ts_kv_store::storage::test::get_returns_none_when_empty")
	func get_returns_none_when_empty() throws {
		let store = StoreDatabase()
		#expect(store.read.get(Count.self) == nil)
	}

	@Test("ts_kv_store::storage::test::get_returns_value_from_slot_a")
	func get_returns_value_from_slot_a() throws {
		var store = StoreDatabase()
		try store.insert(Count.self, owner: "owner", value: 42)
		#expect(store.read.get(Count.self) == 42)
	}

	@Test("ts_kv_store::storage::test::get_returns_value_from_slot_b")
	func get_returns_value_from_slot_b() throws {
		var store = StoreDatabase()
		try store.insert(Count.self, owner: "owner", value: 42)
		#expect(store.read.get(Count.self) == 42)
	}

	@Test("ts_kv_store::storage::test::get_returns_none_when_id_less_than_slot_id")
	func get_returns_none_when_id_less_than_slot_id() throws {
		var store = StoreDatabase()
		let before = store.read
		try store.insert(Count.self, owner: "owner", value: 42)
		#expect(before.get(Count.self) == nil)
	}

	@Test("ts_kv_store::storage::test::get_returns_most_recent_when_both_slots_visible")
	func get_returns_most_recent_when_both_slots_visible() throws {
		var store = StoreDatabase()
		try store.insert(Count.self, owner: "owner", value: 20)
		let previous = store.read
		try store.insert(Count.self, owner: "owner", value: 10)
		#expect(store.read.get(Count.self) == 10)
		#expect(previous.get(Count.self) == 20)
	}

	@Test("ts_kv_store::storage::test::get_returns_value_when_id_exceeds_slot_id")
	func get_returns_value_when_id_exceeds_slot_id() throws {
		var store = StoreDatabase()
		try store.insert(Count.self, owner: "owner", value: 42)
		#expect(store.read.get(Count.self) == 42)
	}

	@Test("ts_kv_store::storage::test::get_returns_visible_value_when_one_slot_is_not_visible")
	func get_returns_visible_value_when_one_slot_is_not_visible() throws {
		var store = StoreDatabase()
		try store.insert(Count.self, owner: "owner", value: 20)
		let visible = store.read
		try store.insert(Count.self, owner: "owner", value: 10)
		#expect(visible.get(Count.self) == 20)
	}

	@Test("ts_kv_store::storage::test::take_returns_none_when_empty")
	func take_returns_none_when_empty() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			#expect(txn.read.get(Count.self) == nil)
			try txn.delete(Count.self)
			try txn.commit()
		}
	}

	@Test("ts_kv_store::storage::test::take_returns_and_clears_slot_a")
	func take_returns_and_clears_slot_a() throws {
		var store = StoreDatabase()
		try store.insert(Count.self, owner: "owner", value: 42)
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			#expect(txn.read.get(Count.self) == 42)
			try txn.delete(Count.self)
			#expect(txn.read.get(Count.self) == nil)
			try txn.commit()
		}
	}

	@Test("ts_kv_store::storage::test::take_returns_and_clears_slot_b")
	func take_returns_and_clears_slot_b() throws {
		var store = StoreDatabase()
		try store.insert(Count.self, owner: "owner", value: 42)
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			#expect(txn.read.get(Count.self) == 42)
			try txn.delete(Count.self)
			#expect(txn.read.get(Count.self) == nil)
			try txn.commit()
		}
	}

	@Test("ts_kv_store::storage::test::take_returns_most_recent_and_clears_its_slot")
	func take_returns_most_recent_and_clears_its_slot() throws {
		var store = StoreDatabase()
		try store.insert(Count.self, owner: "owner", value: 20)
		let previous = store.read
		try store.insert(Count.self, owner: "owner", value: 10)
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			#expect(txn.read.get(Count.self) == 10)
			try txn.delete(Count.self)
			try txn.commit()
		}
		#expect(store.read.get(Count.self) == nil)
		#expect(previous.get(Count.self) == 20)
	}

	@Test("ts_kv_store::storage::test::take_returns_none_when_id_less_than_slot_id")
	func take_returns_none_when_id_less_than_slot_id() throws {
		var store = StoreDatabase()
		let previous = store.read
		try store.insert(Count.self, owner: "owner", value: 42)
		#expect(previous.get(Count.self) == nil)
		#expect(store.read.get(Count.self) == 42)
	}

	@Test("ts_kv_store::storage::test::take_returns_visible_value_when_one_slot_is_not_visible")
	func take_returns_visible_value_when_one_slot_is_not_visible() throws {
		var store = StoreDatabase()
		try store.insert(Count.self, owner: "owner", value: 20)
		var previous = store
		try store.insert(Count.self, owner: "owner", value: 10)
		#expect(previous.read.get(Count.self) == 20)
		try previous.delete(Count.self, owner: "owner")
		#expect(previous.read.get(Count.self) == nil)
		#expect(store.read.get(Count.self) == 10)
	}

	@Test("ts_kv_store::storage::test::internal_clone_returns_none_when_empty")
	func internal_clone_returns_none_when_empty() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			#expect(try txn.update(Count.self) { _ in Issue.record("Unexpected value") } == nil)
		}
	}

	@Test("ts_kv_store::storage::test::internal_clone_copies_committed_value_into_free_slot")
	func internal_clone_copies_committed_value_into_free_slot() throws {
		var store = StoreDatabase()
		try store.insert(Count.self, owner: "owner", value: 10)
		let committed = store.read
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.update(Count.self) { $0 = 99 }
			#expect(txn.read.get(Count.self) == 99)
			#expect(committed.get(Count.self) == 10)
		}
		#expect(store.read.get(Count.self) == 10)
	}

	@Test("ts_kv_store::storage::test::internal_clone_reuses_slot_from_same_txn")
	func internal_clone_reuses_slot_from_same_txn() throws {
		var store = StoreDatabase()
		try store.insert(Count.self, owner: "owner", value: 10)
		let committed = store.read
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(Count.self, value: 99)
			try txn.update(Count.self) { $0 += 1 }
			#expect(txn.read.get(Count.self) == 100)
			#expect(committed.get(Count.self) == 10)
		}
	}

	@Test("ts_kv_store::storage::test::internal_clone_overwrites_older_of_two_committed_slots")
	func internal_clone_overwrites_older_of_two_committed_slots() throws {
		var store = StoreDatabase()
		try store.insert(Count.self, owner: "owner", value: 20)
		try store.insert(Count.self, owner: "owner", value: 10)
		let committed = store.read
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.update(Count.self) { $0 = 99 }
			#expect(txn.read.get(Count.self) == 99)
			#expect(committed.get(Count.self) == 10)
		}
	}

	@Test("ts_kv_store::storage::test::set_into_empty_writes_to_slot_a")
	func set_into_empty_writes_to_slot_a() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(Count.self, value: 42)
			#expect(txn.read.get(Count.self) == 42)
			try txn.commit()
		}
	}

	@Test("ts_kv_store::storage::test::set_overwrites_same_txn_id_in_slot_a")
	func set_overwrites_same_txn_id_in_slot_a() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(Count.self, value: 1)
			try txn.insert(Count.self, value: 99)
			#expect(txn.read.get(Count.self) == 99)
			try txn.commit()
		}
	}

	@Test("ts_kv_store::storage::test::set_overwrites_same_txn_id_in_slot_b")
	func set_overwrites_same_txn_id_in_slot_b() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(Count.self, value: 1)
			try txn.insert(Count.self, value: 99)
			#expect(txn.read.get(Count.self) == 99)
			try txn.commit()
		}
	}

	@Test("ts_kv_store::storage::test::set_overwrites_older_slot_when_both_valid")
	func set_overwrites_older_slot_when_both_valid() throws {
		var store = StoreDatabase()
		try store.insert(Count.self, owner: "owner", value: 20)
		try store.insert(Count.self, owner: "owner", value: 10)
		let committed = store.read
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(Count.self, value: 99)
			#expect(txn.read.get(Count.self) == 99)
			#expect(committed.get(Count.self) == 10)
			try txn.commit()
		}
	}

	@Test("ts_kv_store::storage::test::set_writes_to_empty_slot_a_when_slot_b_populated")
	func set_writes_to_empty_slot_a_when_slot_b_populated() throws {
		var store = StoreDatabase()
		try store.insert(Count.self, owner: "owner", value: 20)
		let committed = store.read
		try store.insert(Count.self, owner: "owner", value: 99)
		#expect(store.read.get(Count.self) == 99)
		#expect(committed.get(Count.self) == 20)
	}

	@Test("ts_kv_store::storage::test::set_writes_to_slot_b_when_slot_a_populated")
	func set_writes_to_slot_b_when_slot_a_populated() throws {
		var store = StoreDatabase()
		try store.insert(Count.self, owner: "owner", value: 10)
		let committed = store.read
		try store.insert(Count.self, owner: "owner", value: 99)
		#expect(store.read.get(Count.self) == 99)
		#expect(committed.get(Count.self) == 10)
	}

	@Test("ts_kv_store::storage::txn_test::commit_with_mismatched_id_fails")
	func commit_with_mismatched_id_fails() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.rollback()
			#expect(throws: StoreError.transactionFailed) { try txn.commit() }
		}
	}

	@Test("ts_kv_store::storage::txn_test::commit_then_recommit_fails")
	func commit_then_recommit_fails() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.commit()
			#expect(throws: StoreError.transactionFailed) { try txn.commit() }
		}
	}

	@Test("ts_kv_store::storage::txn_test::clear_transaction_rolls_back_and_frees_singleton_entry")
	func clear_transaction_rolls_back_and_frees_singleton_entry() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(Count.self, value: 42)
			#expect(txn.read.get(Count.self) == 42)
		}
		#expect(store.read.get(Count.self) == nil)
	}

	@Test("ts_kv_store::storage::txn_test::with_mut_singleton_on_a_removed_value_records_no_mutation")
	func with_mut_singleton_on_a_removed_value_records_no_mutation() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")
		let sub = try store.subscribe(NotifiedCount.self, subscriber: subscriber)
		try store.insert(NotifiedCount.self, owner: "owner", value: 42)
		try store.delete(NotifiedCount.self, owner: "owner")
		_ = store.takeNotifications()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			let result: Void? = try txn.update(NotifiedCount.self) { $0 = 7 }
			#expect(result == nil)
			#expect(txn.read.get(NotifiedCount.self) == nil)
			try txn.commit()
		}
		#expect(store.notifications(sub).compactMap { $0.countEvent() } == [])
	}

	@Test("ts_kv_store::storage::txn_test::with_mut_singleton_without_a_change_records_no_mutation")
	func with_mut_singleton_without_a_change_records_no_mutation() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")
		let sub = try store.subscribe(NotifiedCount.self, subscriber: subscriber)
		try store.insert(NotifiedCount.self, owner: "owner", value: 42)
		_ = store.takeNotifications()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			let result: Void? = try txn.update(NotifiedCount.self) { $0 = 42 }
			#expect(result != nil)
			#expect(txn.read.get(NotifiedCount.self) == 42)
			try txn.commit()
		}
		#expect(store.notifications(sub).compactMap { $0.countEvent() } == [])
	}

	@Test(
		"ts_kv_store::storage::txn_test::with_mut_singleton_keeps_a_mutation_from_earlier_in_the_txn"
	)
	func with_mut_singleton_keeps_a_mutation_from_earlier_in_the_txn() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")
		let sub = try store.subscribe(NotifiedCount.self, subscriber: subscriber)
		try store.insert(NotifiedCount.self, owner: "owner", value: 42)
		_ = store.takeNotifications()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(NotifiedCount.self, value: 7)
			let result: Void? = try txn.update(NotifiedCount.self) { $0 = 7 }
			#expect(result != nil)
			#expect(txn.read.get(NotifiedCount.self) == 7)
			try txn.commit()
		}
		#expect(store.notifications(sub).compactMap { $0.countEvent() } == [.upsert(7)])
	}
}
