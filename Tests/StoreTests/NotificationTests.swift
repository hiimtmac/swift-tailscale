// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from ts_kv_store at b44db0da2dc2cc4becd58d1337e81267cf426e17.

import Testing

@testable import Store

enum NotifiedCount: SingletonDescriptor {
	typealias Value = UInt64
	static let owner = "owner"
	static let includesNotificationValue = true
}
enum NotifiedItems: TableDescriptor {
	typealias Key = UInt32
	typealias Value = String
	static let owner = "owner"
	static let includesNotificationValue = true
}

@Suite("ts_kv_store::pub_sub::tests")
struct NotificationTests {
	@Test("e2e_first_insert_into_empty_table_is_table_upsert")
	func firstInsert() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")
		let subscription = try store.subscribe(NotifiedItems.self, subscriber: subscriber)
		try store.insert(NotifiedItems.self, owner: "owner", key: 1, value: "a")
		try store.insert(NotifiedItems.self, owner: "owner", key: 2, value: "b")
		let calls = store.takeNotifications()
		#expect(calls.count == 2)
		#expect(calls[0][subscription]?[0].table(NotifiedItems.self) == .tableUpsert([1]))
		#expect(calls[1][subscription]?[0].table(NotifiedItems.self) == .keyUpsert(2, "b"))
	}

	@Test("e2e_singleton_subscription")
	func singleton() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")
		let subscription = try store.subscribe(NotifiedCount.self, subscriber: subscriber)
		try store.insert(NotifiedCount.self, owner: "owner", value: 42)
		try store.delete(NotifiedCount.self, owner: "owner")
		let calls = store.takeNotifications()
		#expect(calls.count == 2)
		#expect(calls[0][subscription]?[0].singleton(NotifiedCount.self) == .upsert(42))
		#expect(calls[1][subscription]?[0].singleton(NotifiedCount.self) == .remove)
	}

	@Test("e2e_rolled_back_transaction_notifies_nothing")
	func rollback() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")
		_ = try store.subscribe(NotifiedItems.self, subscriber: subscriber)
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(NotifiedItems.self, key: 1, value: "a")
		}
		#expect(store.takeNotifications().isEmpty)
	}

	@Test("e2e_singleton_with_mut_to_same_value_does_not_notify")
	func unchanged() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")
		_ = try store.subscribe(NotifiedCount.self, subscriber: subscriber)
		try store.insert(NotifiedCount.self, owner: "owner", value: 7)
		_ = store.takeNotifications()
		try store.update(NotifiedCount.self, owner: "owner") { _ in }
		#expect(store.takeNotifications().isEmpty)
	}
}
