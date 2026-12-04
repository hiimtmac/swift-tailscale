// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from ts_kv_store at 5dfd5a021c0df79f0337ccb3b8135fc19d9d7e8c.
import Testing

@testable import Store

@Suite("ts_kv_store::pub_sub::test")
struct DefaultSingletonNotificationTests {
	func makeStore() throws(StoreError) -> (StoreDatabase, Subscription) {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")
		let subscription = try store.subscribe(DefaultCount.self, subscriber: subscriber)
		return (store, subscription)
	}

	func events(_ store: StoreDatabase, _ subscription: Subscription) -> [SingletonEvent<UInt64>] {
		store.notifications(subscription).compactMap { $0.singleton(DefaultCount.self) }
	}

	@Test("e2e_default_singleton_initialisation_does_not_notify")
	func initialization() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")
		let subscription = try store.subscribeGlobal(subscriber: subscriber)
		try store.insert(NotifiedItems.self, owner: "owner", key: 1, value: "a")
		#expect(store.read.get(DefaultCount.self) == 0)
		#expect(store.notifications(subscription).count == 1)
		#expect(store.notifications(subscription).compactMap { $0.itemEvent() } == [.tableUpsert([1])])
	}

	@Test("e2e_default_singleton_delete_is_upsert_of_default")
	func deleteNotification() throws {
		var (store, subscription) = try makeStore()
		try store.insert(DefaultCount.self, owner: "owner", value: 7)
		try store.delete(DefaultCount.self, owner: "owner")
		try store.insert(DefaultCount.self, owner: "owner", value: 8)
		#expect(try store.remove(DefaultCount.self, owner: "owner") == 8)
		#expect(events(store, subscription) == [.upsert(7), .upsert(0), .upsert(8), .upsert(0)])
	}

	@Test("e2e_default_singleton_delete_of_default_value_is_upsert")
	func deleteDefault() throws {
		var (store, subscription) = try makeStore()
		try store.delete(DefaultCount.self, owner: "owner")
		#expect(events(store, subscription) == [.upsert(0)])
	}

	@Test("e2e_default_singleton_insert_of_default_value_is_upsert")
	func insertDefault() throws {
		var (store, subscription) = try makeStore()
		try store.insert(DefaultCount.self, owner: "owner", value: 0)
		#expect(events(store, subscription) == [.upsert(0)])
	}

	@Test("e2e_default_singleton_delete_then_insert_in_txn_is_upsert")
	func deleteInsert() throws {
		var (store, subscription) = try makeStore()
		try store.insert(DefaultCount.self, owner: "owner", value: 7)
		_ = store.takeNotifications()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.delete(DefaultCount.self)
			try txn.insert(DefaultCount.self, value: 0)
			try txn.commit()
		}
		#expect(events(store, subscription) == [.upsert(0)])
	}

	@Test("e2e_default_singleton_insert_then_delete_in_txn_is_upsert_of_default")
	func insertDelete() throws {
		var (store, subscription) = try makeStore()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(DefaultCount.self, value: 7)
			try txn.delete(DefaultCount.self)
			try txn.commit()
		}
		#expect(events(store, subscription) == [.upsert(0)])
	}

	@Test("e2e_default_singleton_unchanging_with_mut_after_delete_is_upsert_of_default")
	func unchangedAfterDelete() throws {
		var (store, subscription) = try makeStore()
		try store.insert(DefaultCount.self, owner: "owner", value: 7)
		_ = store.takeNotifications()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.delete(DefaultCount.self)
			#expect(try txn.update(DefaultCount.self) { $0 } == 0)
			try txn.commit()
		}
		#expect(events(store, subscription) == [.upsert(0)])
	}

	@Test("e2e_default_singleton_changing_with_mut_after_delete_is_upsert")
	func changedAfterDelete() throws {
		var (store, subscription) = try makeStore()
		try store.insert(DefaultCount.self, owner: "owner", value: 7)
		_ = store.takeNotifications()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.delete(DefaultCount.self)
			try txn.update(DefaultCount.self) { $0 += 1 }
			try txn.commit()
		}
		#expect(events(store, subscription) == [.upsert(1)])
	}

	@Test("e2e_default_singleton_with_mut_notifies_with_new_value")
	func changedOnly() throws {
		var (store, subscription) = try makeStore()
		try store.update(DefaultCount.self, owner: "owner") { $0 += 1 }
		try store.update(DefaultCount.self, owner: "owner") { $0 }
		#expect(events(store, subscription) == [.upsert(1)])
	}

	@Test("e2e_rolled_back_default_singleton_delete_notifies_nothing")
	func rollback() throws {
		var (store, subscription) = try makeStore()
		try store.insert(DefaultCount.self, owner: "owner", value: 7)
		_ = store.takeNotifications()
		try store.transaction(owner: "owner") { txn throws(StoreError) in try txn.delete(DefaultCount.self) }
		#expect(store.takeNotifications().isEmpty)
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.update(DefaultCount.self) { $0 += 1 }
			try txn.commit()
		}
		#expect(events(store, subscription) == [.upsert(8)])
	}

	@Test("e2e_subscribe_and_notify_default_singleton_sends_default_value")
	func notifyCurrent() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")
		let subscription = try store.subscribe(DefaultCount.self, subscriber: subscriber, notifyCurrent: true)
		#expect(events(store, subscription) == [.upsert(0)])
	}

	@Test("e2e_valueless_default_singleton_subscription")
	func valueless() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")
		let subscription = try store.subscribe(QuietDefaultCount.self, subscriber: subscriber)
		try store.insert(QuietDefaultCount.self, owner: "owner", value: 42)
		try store.delete(QuietDefaultCount.self, owner: "owner")
		#expect(
			store.notifications(subscription).compactMap { $0.singleton(QuietDefaultCount.self) } == [
				.upsert(nil), .upsert(nil),
			]
		)
	}
}
