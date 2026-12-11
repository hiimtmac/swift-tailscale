// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from ts_kv_store at b44db0da2dc2cc4becd58d1337e81267cf426e17.

import Testing

@testable import Store

@Suite("ts_kv_store::pub_sub::tests")
struct NotificationPortTests {
	@Test("e2e_single_key_subscription")
	func e2e_single_key_subscription() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")

		try store.insert(NotifiedItems.self, owner: "owner", key: 99, value: "x")
		let sub = try store.subscribe(NotifiedItems.self, subscriber: subscriber, key: 1)
		_ = store.takeNotifications()

		try store.insert(NotifiedItems.self, owner: "owner", key: 1, value: "one")
		try store.insert(NotifiedItems.self, owner: "owner", key: 2, value: "two")
		try store.delete(NotifiedItems.self, owner: "owner", key: 1)

		let got = store.notifications(sub)

		#expect(
			got.compactMap { $0.itemEvent() } == [
				.keyUpsert(1, "one"), .keyRemove(1),
			]
		)
	}

	@Test("e2e_whole_table_subscription")
	func e2e_whole_table_subscription() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")
		let sub = try store.subscribe(NotifiedItems.self, subscriber: subscriber)
		_ = store.takeNotifications()

		try store.transaction(owner: "owner") { txn throws(StoreError) in
			do {
				try txn.insert(NotifiedItems.self, key: 1, value: "a")
				try txn.insert(NotifiedItems.self, key: 2, value: "b")
			}
			try txn.commit()
		}

		try store.clear(NotifiedItems.self, owner: "owner")

		let got = store.notifications(sub)
		#expect(got.compactMap { $0.itemEvent() } == [.tableUpsert([1, 2]), .tableClear])
	}

	@Test("e2e_global_subscription_sees_all_tables")
	func e2e_global_subscription_sees_all_tables() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")
		let sub = try store.subscribeGlobal(subscriber: subscriber)
		try store.insert(NotifiedItems.self, owner: "owner", key: 1, value: "a")
		try store.insert(Plain.self, owner: "owner", key: 2, value: "b")
		let got = store.notifications(sub)
		#expect(got.count == 2)
		#expect(got[0].itemEvent() == .tableUpsert([1]))
		#expect(got[1].table(Plain.self) == .tableUpsert([2]))
	}

	@Test("e2e_global_subscription_sees_singletons")
	func e2e_global_subscription_sees_singletons() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")
		let sub = try store.subscribeGlobal(subscriber: subscriber)
		_ = store.takeNotifications()

		try store.insert(NotifiedCount.self, owner: "owner", value: 7)
		try store.delete(NotifiedCount.self, owner: "owner")

		#expect(store.notifications(sub).compactMap { $0.countEvent() } == [.upsert(7), .remove])
	}

	@Test("e2e_valueless_singleton_subscription")
	func e2e_valueless_singleton_subscription() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")
		let sub = try store.subscribe(Quiet.self, subscriber: subscriber)
		_ = store.takeNotifications()

		try store.insert(Quiet.self, owner: "owner", value: 42)
		try store.delete(Quiet.self, owner: "owner")

		let got = store.notifications(sub)
		#expect(got.compactMap { $0.quietEvent() } == [.upsert(nil), .remove])
	}

	@Test("e2e_arc_singleton_subscription")
	func e2e_arc_singleton_subscription() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")
		let sub = try store.subscribe(NotifiedShared.self, subscriber: subscriber)
		try store.insert(NotifiedShared.self, owner: "owner", value: SharedText("hello"))
		try store.delete(NotifiedShared.self, owner: "owner")
		let got = store.notifications(sub)
		#expect(got.count == 2)
		#expect(got[0].singleton(NotifiedShared.self) == .upsert(SharedText("hello")))
		#expect(got[1].singleton(NotifiedShared.self) == .remove)
	}

	@Test("e2e_singleton_with_mut_notifies_with_new_value")
	func e2e_singleton_with_mut_notifies_with_new_value() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")
		let sub = try store.subscribe(NotifiedCount.self, subscriber: subscriber)
		try store.insert(NotifiedCount.self, owner: "owner", value: 0)
		_ = store.takeNotifications()

		try store.update(NotifiedCount.self, owner: "owner", { v in v += 1 })
		try store.update(NotifiedCount.self, owner: "owner", { v in v += 1 })

		#expect(store.notifications(sub).compactMap { $0.countEvent() } == [.upsert(1), .upsert(2)])
	}

	@Test("e2e_singleton_with_mut_notifies_once_per_call")
	func e2e_singleton_with_mut_notifies_once_per_call() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")
		_ = try store.subscribe(NotifiedCount.self, subscriber: subscriber)
		try store.insert(NotifiedCount.self, owner: "owner", value: 0)
		_ = store.takeNotifications()

		try store.update(NotifiedCount.self, owner: "owner", { v in v = 1 })

		#expect(store.pendingNotifications.count == 1)
	}

	@Test("e2e_singleton_insert_then_with_mut_to_same_value_notifies")
	func e2e_singleton_insert_then_with_mut_to_same_value_notifies() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")
		let sub = try store.subscribe(NotifiedCount.self, subscriber: subscriber)
		try store.insert(NotifiedCount.self, owner: "owner", value: 0)
		_ = store.takeNotifications()

		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(NotifiedCount.self, value: 7)
			try txn.update(NotifiedCount.self, { v in v = 7 })
			try txn.commit()
		}

		#expect(store.notifications(sub).compactMap { $0.countEvent() } == [.upsert(7)])
	}

	@Test("e2e_singleton_with_mut_after_remove_does_not_notify")
	func e2e_singleton_with_mut_after_remove_does_not_notify() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")
		let sub = try store.subscribe(NotifiedCount.self, subscriber: subscriber)
		try store.insert(NotifiedCount.self, owner: "owner", value: 7)
		try store.delete(NotifiedCount.self, owner: "owner")
		_ = store.takeNotifications()
		#expect(
			try store.update(NotifiedCount.self, owner: "owner") { _ in
				Issue.record("Absent value called callback")
			} == nil
		)
		#expect(store.notifications(sub).isEmpty)
	}

	@Test("e2e_singleton_with_mut_after_remove_does_not_notify_on_a_committing_txn")
	func e2e_singleton_with_mut_after_remove_does_not_notify_on_a_committing_txn() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")
		let sub = try store.subscribe(NotifiedCount.self, subscriber: subscriber)
		try store.insert(NotifiedCount.self, owner: "owner", value: 7)
		try store.delete(NotifiedCount.self, owner: "owner")
		_ = store.takeNotifications()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			#expect(
				try txn.update(NotifiedCount.self) { _ in Issue.record("Absent value called callback") }
					== nil
			)
			try txn.insert(NotifiedItems.self, key: 1, value: "a")
			try txn.commit()
		}
		#expect(store.notifications(sub).isEmpty)
	}

	@Test("e2e_commit_without_singleton_writes_does_not_renotify")
	func e2e_commit_without_singleton_writes_does_not_renotify() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")
		let sub = try store.subscribe(NotifiedCount.self, subscriber: subscriber)
		try store.insert(NotifiedCount.self, owner: "owner", value: 1)
		try store.insert(NotifiedCount.self, owner: "owner", value: 2)
		_ = store.takeNotifications()

		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(NotifiedItems.self, key: 9, value: "z")
			try txn.commit()
		}

		#expect(store.notifications(sub).isEmpty)
	}

	@Test("e2e_singleton_with_mut_when_absent_does_not_notify")
	func e2e_singleton_with_mut_when_absent_does_not_notify() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")
		let sub = try store.subscribe(NotifiedCount.self, subscriber: subscriber)
		_ = store.takeNotifications()

		#expect(try store.update(NotifiedCount.self, owner: "owner", { v in v = 1 }) == nil)

		#expect(store.notifications(sub).isEmpty)
	}

	@Test("e2e_singleton_with_mut_coalesced_within_one_transaction")
	func e2e_singleton_with_mut_coalesced_within_one_transaction() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")
		let sub = try store.subscribe(NotifiedCount.self, subscriber: subscriber)
		try store.insert(NotifiedCount.self, owner: "owner", value: 0)
		_ = store.takeNotifications()

		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.update(NotifiedCount.self, { v in v += 1 })
			try txn.update(NotifiedCount.self, { v in v += 1 })
			try txn.commit()
		}

		#expect(store.pendingNotifications.count == 1)
		#expect(store.notifications(sub).compactMap { $0.countEvent() } == [.upsert(2)])
	}

	@Test("e2e_rolled_back_singleton_with_mut_notifies_nothing")
	func e2e_rolled_back_singleton_with_mut_notifies_nothing() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")
		let sub = try store.subscribe(NotifiedCount.self, subscriber: subscriber)
		try store.insert(NotifiedCount.self, owner: "owner", value: 1)
		_ = store.takeNotifications()
		do {
			try store.transaction(owner: "owner") { txn throws(StoreError) in
				try txn.update(NotifiedCount.self, { v in v += 1 })
			}
		}

		#expect(store.notifications(sub).isEmpty)
		#expect(store.read.get(NotifiedCount.self) == 1)
	}

	@Test("e2e_arc_singleton_with_mut_notifies")
	func e2e_arc_singleton_with_mut_notifies() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")
		let sub = try store.subscribe(NotifiedShared.self, subscriber: subscriber)
		try store.insert(NotifiedShared.self, owner: "owner", value: SharedText("hello"))
		_ = store.takeNotifications()
		try store.update(NotifiedShared.self, owner: "owner") { $0 = SharedText($0.value + "!") }
		let got = store.notifications(sub)
		#expect(got.count == 1)
		#expect(got[0].singleton(NotifiedShared.self) == .upsert(SharedText("hello!")))
	}

	@Test("e2e_singleton_with_mut_only_notifies_subscribers_of_that_singleton")
	func e2e_singleton_with_mut_only_notifies_subscribers_of_that_singleton() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")
		let sharedSub = try store.subscribe(NotifiedShared.self, subscriber: subscriber)
		try store.insert(NotifiedCount.self, owner: "owner", value: 0)
		_ = store.takeNotifications()

		try store.update(NotifiedCount.self, owner: "owner", { v in v = 1 })

		#expect(store.notifications(sharedSub).isEmpty)
	}

	@Test("e2e_no_singleton_subscribers_commits_mutated_value")
	func e2e_no_singleton_subscribers_commits_mutated_value() throws {
		var store = StoreDatabase(notificationsEnabled: true)

		try store.insert(NotifiedCount.self, owner: "owner", value: 0)
		try store.update(NotifiedCount.self, owner: "owner", { v in v += 7 })
		#expect(store.read.get(NotifiedCount.self) == 7)
	}

	@Test("e2e_global_subscription_sees_singleton_with_mut")
	func e2e_global_subscription_sees_singleton_with_mut() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")
		let sub = try store.subscribeGlobal(subscriber: subscriber)
		try store.insert(NotifiedCount.self, owner: "owner", value: 0)
		_ = store.takeNotifications()

		try store.update(NotifiedCount.self, owner: "owner", { v in v = 3 })

		#expect(store.notifications(sub).compactMap { $0.countEvent() } == [.upsert(3)])
	}

	@Test("e2e_notifications_grouped_by_subscription")
	func e2e_notifications_grouped_by_subscription() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriberA = store.registerSubscriber(owner: "owner")
		let subscriberB = store.registerSubscriber(owner: "owner")

		try store.insert(NotifiedItems.self, owner: "owner", key: 99, value: "x")
		let keySub = try store.subscribe(NotifiedItems.self, subscriber: subscriberA, key: 1)
		let tableSub = try store.subscribe(NotifiedItems.self, subscriber: subscriberB)
		_ = store.takeNotifications()

		try store.insert(NotifiedItems.self, owner: "owner", key: 1, value: "one")

		#expect(store.notifications(keySub).compactMap { $0.itemEvent() } == [.keyUpsert(1, "one")])
		#expect(store.notifications(tableSub).compactMap { $0.itemEvent() } == [.keyUpsert(1, "one")])
	}

	@Test("e2e_unsubscribe_stops_notifications")
	func e2e_unsubscribe_stops_notifications() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")
		let sub = try store.subscribe(NotifiedItems.self, subscriber: subscriber)

		store.unsubscribe(NotifiedItems.self, subscription: sub)
		_ = store.takeNotifications()

		try store.insert(NotifiedItems.self, owner: "owner", key: 1, value: "a")
		#expect(store.notifications(sub).isEmpty)
	}

	@Test("e2e_unsubscribe_global_stops_notifications")
	func e2e_unsubscribe_global_stops_notifications() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")
		let gone = try store.subscribeGlobal(subscriber: subscriber)
		let kept = try store.subscribeGlobal(subscriber: subscriber)

		store.unsubscribeGlobal(gone)
		_ = store.takeNotifications()

		try store.insert(NotifiedItems.self, owner: "owner", key: 1, value: "a")
		try store.insert(NotifiedCount.self, owner: "owner", value: 7)

		#expect(store.notifications(gone).isEmpty)

		let keptEvents = store.notifications(kept)
		#expect(keptEvents.count == 2)
		#expect(keptEvents[0].itemEvent() == .tableUpsert([1]))
		#expect(keptEvents[1].countEvent() == .upsert(7))
	}

	@Test("e2e_remove_subscriber_stops_notifications")
	func e2e_remove_subscriber_stops_notifications() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let gone = store.registerSubscriber(owner: "owner")
		let kept = store.registerSubscriber(owner: "owner")

		let tableSub = try store.subscribe(NotifiedItems.self, subscriber: gone)
		let singletonSub = try store.subscribe(NotifiedCount.self, subscriber: gone)
		let globalSub = try store.subscribeGlobal(subscriber: gone)
		let keptSub = try store.subscribe(NotifiedItems.self, subscriber: kept)

		store.removeSubscriber(gone)
		_ = store.takeNotifications()

		try store.insert(NotifiedItems.self, owner: "owner", key: 1, value: "a")
		try store.insert(NotifiedCount.self, owner: "owner", value: 7)

		#expect(store.notifications(tableSub).isEmpty)
		#expect(store.notifications(singletonSub).isEmpty)
		#expect(store.notifications(globalSub).isEmpty)

		#expect(store.notifications(keptSub).compactMap { $0.itemEvent() } == [.tableUpsert([1])])
	}

	@Test("e2e_removed_subscriber_cannot_subscribe_again")
	func e2e_removed_subscriber_cannot_subscribe_again() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")
		store.removeSubscriber(subscriber)
		#expect(throws: StoreError.unknownSubscriber) {
			try store.subscribe(NotifiedItems.self, subscriber: subscriber)
		}
		#expect(throws: StoreError.unknownSubscriber) {
			try store.subscribe(NotifiedCount.self, subscriber: subscriber)
		}
	}

	@Test("e2e_iter_mut_notifies_visited_keys")
	func e2e_iter_mut_notifies_visited_keys() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")
		let sub = try store.subscribe(NotifiedItems.self, subscriber: subscriber)
		try store.seedItems([1, 2])
		_ = store.takeNotifications()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.updateEach(NotifiedItems.self) { _, value in
				value.append("!")
				return true
			}
			try txn.commit()
		}
		#expect(store.notifications(sub).compactMap { $0.itemEvent() } == [.tableUpsert([1, 2])])
	}

	@Test("e2e_iter_mut_notifies_key_subscription")
	func e2e_iter_mut_notifies_key_subscription() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")
		let sub = try store.subscribe(NotifiedItems.self, subscriber: subscriber, key: 1)
		try store.seedItems([1, 2])
		_ = store.takeNotifications()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.updateEach(NotifiedItems.self) { _, value in
				value.append("!")
				return true
			}
			try txn.commit()
		}
		#expect(store.notifications(sub).compactMap { $0.itemEvent() } == [.keyUpsert(1, "v1!")])
	}

	@Test("e2e_partial_iter_mut_notifies_only_visited_keys")
	func e2e_partial_iter_mut_notifies_only_visited_keys() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")
		let sub = try store.subscribe(NotifiedItems.self, subscriber: subscriber)
		try store.seedItems([1, 2])
		_ = store.takeNotifications()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.updateEach(NotifiedItems.self) { _, value in
				value.append("!")
				return false
			}
			try txn.commit()
		}
		let got = store.notifications(sub).compactMap { $0.itemEvent() }
		#expect(got.count == 1)
		#expect(got[0] == .keyUpsert(1, "v1!") || got[0] == .keyUpsert(2, "v2!"))
	}

	@Test("e2e_iter_mut_with_remove_in_same_txn")
	func e2e_iter_mut_with_remove_in_same_txn() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")
		let sub = try store.subscribe(NotifiedItems.self, subscriber: subscriber)
		try store.seedItems([1, 2, 3])
		_ = store.takeNotifications()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.delete(NotifiedItems.self, key: 2)
			try txn.updateEach(NotifiedItems.self) { _, value in
				value.append("!")
				return true
			}
			try txn.commit()
		}
		#expect(
			store.notifications(sub).compactMap { $0.itemEvent() } == [.keyRemove(2), .tableUpsert([1, 3])]
		)
	}

	@Test("e2e_iter_mut_on_empty_table_notifies_nothing")
	func e2e_iter_mut_on_empty_table_notifies_nothing() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")
		let sub = try store.subscribe(NotifiedItems.self, subscriber: subscriber)
		try store.seedItems([])
		_ = store.takeNotifications()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			#expect(
				try txn.updateEach(NotifiedItems.self) { _, _ in
					Issue.record("Unexpected row")
					return true
				} == 0
			)
			try txn.commit()
		}
		#expect(store.notifications(sub).compactMap { $0.itemEvent() } == [])
	}

	@Test("e2e_mutations_coalesced_within_one_transaction")
	func e2e_mutations_coalesced_within_one_transaction() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")
		let sub = try store.subscribe(NotifiedItems.self, subscriber: subscriber)
		_ = store.takeNotifications()

		try store.transaction(owner: "owner") { txn throws(StoreError) in
			do {
				try txn.insert(NotifiedItems.self, key: 1, value: "a")
				try txn.insert(NotifiedItems.self, key: 2, value: "b")
				try txn.insert(NotifiedItems.self, key: 3, value: "c")
			}
			try txn.commit()
		}

		#expect(store.pendingNotifications.count == 1)
		let got = store.notifications(sub)
		#expect(got.count == 1)
		#expect(got[0].itemEvent() == .tableUpsert([1, 2, 3]))
	}

	@Test("e2e_insert_then_remove_in_one_txn_notifies_nothing")
	func e2e_insert_then_remove_in_one_txn_notifies_nothing() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")
		let sub = try store.subscribe(NotifiedItems.self, subscriber: subscriber)

		try store.seedItems([9])
		_ = store.takeNotifications()

		try store.transaction(owner: "owner") { txn throws(StoreError) in
			do {
				try txn.insert(NotifiedItems.self, key: 1, value: "a")
				try txn.delete(NotifiedItems.self, key: 1)
			}
			try txn.commit()
		}

		#expect(store.notifications(sub).isEmpty)
	}

	@Test("e2e_insert_then_remove_in_one_txn_still_reports_other_keys")
	func e2e_insert_then_remove_in_one_txn_still_reports_other_keys() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")
		let sub = try store.subscribe(NotifiedItems.self, subscriber: subscriber)
		try store.seedItems([9])
		_ = store.takeNotifications()

		try store.transaction(owner: "owner") { txn throws(StoreError) in
			do {
				try txn.insert(NotifiedItems.self, key: 1, value: "a")
				try txn.delete(NotifiedItems.self, key: 1)

				try txn.delete(NotifiedItems.self, key: 9)
			}
			try txn.commit()
		}

		#expect(store.notifications(sub).compactMap { $0.itemEvent() } == [.keyRemove(9)])
	}

	@Test("e2e_insert_then_clear_in_one_txn_notifies_nothing")
	func e2e_insert_then_clear_in_one_txn_notifies_nothing() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")
		let sub = try store.subscribe(NotifiedItems.self, subscriber: subscriber)
		_ = store.takeNotifications()

		try store.transaction(owner: "owner") { txn throws(StoreError) in
			do {
				try txn.insert(NotifiedItems.self, key: 1, value: "a")
				try txn.clear(NotifiedItems.self)
			}
			try txn.commit()
		}

		#expect(store.notifications(sub).isEmpty)
	}

	@Test("e2e_clear_of_populated_table_still_notifies")
	func e2e_clear_of_populated_table_still_notifies() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")
		let sub = try store.subscribe(NotifiedItems.self, subscriber: subscriber)
		try store.seedItems([1])
		_ = store.takeNotifications()

		try store.transaction(owner: "owner") { txn throws(StoreError) in
			do {
				try txn.insert(NotifiedItems.self, key: 2, value: "b")
				try txn.clear(NotifiedItems.self)
			}
			try txn.commit()
		}

		#expect(store.notifications(sub).compactMap { $0.itemEvent() } == [.tableClear])
	}

	@Test("e2e_subscribe_and_notify_singleton_sends_current_value")
	func e2e_subscribe_and_notify_singleton_sends_current_value() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")
		try store.insert(NotifiedCount.self, owner: "owner", value: 6)
		try store.insert(NotifiedCount.self, owner: "owner", value: 7)
		_ = store.takeNotifications()

		let sub = try store.subscribe(NotifiedCount.self, subscriber: subscriber, notifyCurrent: true)

		#expect(store.notifications(sub).compactMap { $0.countEvent() } == [.upsert(7)])
	}

	@Test("e2e_subscribe_and_notify_valueless_singleton_sends_presence")
	func e2e_subscribe_and_notify_valueless_singleton_sends_presence() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")
		try store.insert(Quiet.self, owner: "owner", value: 7)
		_ = store.takeNotifications()

		let sub = try store.subscribe(Quiet.self, subscriber: subscriber, notifyCurrent: true)

		#expect(store.notifications(sub).compactMap { $0.quietEvent() } == [.upsert(nil)])
	}

	@Test("e2e_subscribe_and_notify_valueless_singleton_without_value_sends_nothing")
	func e2e_subscribe_and_notify_valueless_singleton_without_value_sends_nothing() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")
		try store.insert(Quiet.self, owner: "owner", value: 7)
		try store.delete(Quiet.self, owner: "owner")
		_ = store.takeNotifications()

		let sub = try store.subscribe(Quiet.self, subscriber: subscriber, notifyCurrent: true)

		#expect(store.notifications(sub).isEmpty)
		#expect(store.pendingNotifications.count == 0)
	}

	@Test("e2e_subscribe_and_notify_singleton_without_value_sends_nothing")
	func e2e_subscribe_and_notify_singleton_without_value_sends_nothing() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")
		_ = store.takeNotifications()

		let sub = try store.subscribe(NotifiedCount.self, subscriber: subscriber, notifyCurrent: true)

		#expect(store.notifications(sub).isEmpty)
		#expect(store.pendingNotifications.count == 0)
	}

	@Test("e2e_subscribe_and_notify_singleton_then_receives_updates")
	func e2e_subscribe_and_notify_singleton_then_receives_updates() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")
		try store.insert(NotifiedCount.self, owner: "owner", value: 7)
		_ = store.takeNotifications()

		let sub = try store.subscribe(NotifiedCount.self, subscriber: subscriber, notifyCurrent: true)
		try store.insert(NotifiedCount.self, owner: "owner", value: 8)
		try store.delete(NotifiedCount.self, owner: "owner")

		#expect(
			store.notifications(sub).compactMap { $0.countEvent() } == [
				.upsert(7), .upsert(8), .remove,
			]
		)
	}

	@Test("e2e_subscribe_and_notify_arc_singleton_sends_current_value")
	func e2e_subscribe_and_notify_arc_singleton_sends_current_value() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")
		try store.insert(NotifiedShared.self, owner: "owner", value: SharedText("hello"))
		let sub = try store.subscribe(NotifiedShared.self, subscriber: subscriber, notifyCurrent: true)
		let got = store.notifications(sub)
		#expect(got.count == 1)
		#expect(got[0].singleton(NotifiedShared.self) == .upsert(SharedText("hello")))
	}

	@Test("e2e_subscribe_key_and_notify_sends_current_value")
	func e2e_subscribe_key_and_notify_sends_current_value() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")
		try store.insert(NotifiedItems.self, owner: "owner", key: 1, value: "one")
		_ = store.takeNotifications()

		let sub = try store.subscribe(
			NotifiedItems.self,
			subscriber: subscriber,
			key: 1,
			notifyCurrent: true
		)

		#expect(store.notifications(sub).compactMap { $0.itemEvent() } == [.keyUpsert(1, "one")])
	}

	@Test("e2e_subscribe_key_and_notify_missing_key_sends_nothing")
	func e2e_subscribe_key_and_notify_missing_key_sends_nothing() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")

		try store.insert(NotifiedItems.self, owner: "owner", key: 2, value: "two")
		_ = store.takeNotifications()

		let sub = try store.subscribe(
			NotifiedItems.self,
			subscriber: subscriber,
			key: 1,
			notifyCurrent: true
		)

		#expect(store.notifications(sub).isEmpty)
		#expect(store.pendingNotifications.count == 0)
	}

	@Test("e2e_no_subscribers_commits_inserts_and_removes")
	func e2e_no_subscribers_commits_inserts_and_removes() throws {
		var store = StoreDatabase(notificationsEnabled: true)

		try store.insert(NotifiedItems.self, owner: "owner", key: 1, value: "a")
		try store.insert(NotifiedItems.self, owner: "owner", key: 2, value: "b")
		try store.insert(NotifiedItems.self, owner: "owner", key: 2, value: "b2")
		try store.delete(NotifiedItems.self, owner: "owner", key: 1)

		#expect(store.read.rows(NotifiedItems.self) == [2: "b2"])
		#expect(store.read.get(NotifiedItems.self, key: 1) == nil)
	}

	@Test("e2e_no_subscribers_commits_mixed_mutations_in_one_txn")
	func e2e_no_subscribers_commits_mixed_mutations_in_one_txn() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		try store.seedItems([1, 2, 3])

		try store.transaction(owner: "owner") { txn throws(StoreError) in
			do {
				try txn.delete(NotifiedItems.self, key: 2)
				try txn.insert(NotifiedItems.self, key: 4, value: "v4")
				try txn.update(NotifiedItems.self, key: 1, { v in v.append("!") })
			}
			try txn.commit()
		}

		#expect(
			store.read.rows(NotifiedItems.self) == [
				1: "v1!",
				3: "v3",
				4: "v4",
			]
		)
	}

	@Test("e2e_no_subscribers_commits_clear")
	func e2e_no_subscribers_commits_clear() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		try store.seedItems([1, 2])

		try store.transaction(owner: "owner") { txn throws(StoreError) in
			do {
				try txn.clear(NotifiedItems.self)
				try txn.insert(NotifiedItems.self, key: 3, value: "c")
			}
			try txn.commit()
		}

		#expect(store.read.rows(NotifiedItems.self) == [3: "c"])

		try store.clear(NotifiedItems.self, owner: "owner")
		#expect(store.read.rows(NotifiedItems.self).isEmpty)
		#expect(store.read.rows(NotifiedItems.self).isEmpty)
	}

	@Test("e2e_unwatched_table_commits_while_watched_table_notifies")
	func e2e_unwatched_table_commits_while_watched_table_notifies() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")

		let sub = try store.subscribe(NotifiedItems.self, subscriber: subscriber)
		_ = store.takeNotifications()

		try store.transaction(owner: "owner") { txn throws(StoreError) in
			do {
				try txn.insert(NotifiedItems.self, key: 1, value: "a")
				try txn.insert(Plain.self, key: 2, value: "b")
			}
			try txn.commit()
		}

		#expect(store.read.get(Plain.self, key: 2) == "b")
		#expect(store.notifications(sub).compactMap { $0.itemEvent() } == [.tableUpsert([1])])
	}

	@Test("e2e_subscribing_after_unwatched_inserts_sees_per_key_upserts")
	func e2e_subscribing_after_unwatched_inserts_sees_per_key_upserts() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")

		try store.insert(NotifiedItems.self, owner: "owner", key: 1, value: "a")

		let sub = try store.subscribe(NotifiedItems.self, subscriber: subscriber)
		_ = store.takeNotifications()

		try store.insert(NotifiedItems.self, owner: "owner", key: 2, value: "b")

		try store.delete(NotifiedItems.self, owner: "owner", key: 1)

		#expect(
			store.notifications(sub).compactMap { $0.itemEvent() } == [
				.keyUpsert(2, "b"), .keyRemove(1),
			]
		)
	}

	@Test("e2e_subscribing_after_unwatched_clear_sees_table_upsert")
	func e2e_subscribing_after_unwatched_clear_sees_table_upsert() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")

		try store.seedItems([1, 2])
		try store.clear(NotifiedItems.self, owner: "owner")

		let sub = try store.subscribe(NotifiedItems.self, subscriber: subscriber)
		_ = store.takeNotifications()

		try store.insert(NotifiedItems.self, owner: "owner", key: 3, value: "c")

		#expect(store.notifications(sub).compactMap { $0.itemEvent() } == [.tableUpsert([3])])
	}

	@Test("e2e_no_singleton_subscribers_commits_value")
	func e2e_no_singleton_subscribers_commits_value() throws {
		var store = StoreDatabase(notificationsEnabled: true)

		try store.insert(NotifiedCount.self, owner: "owner", value: 7)
		#expect(store.read.get(NotifiedCount.self) == 7)

		try store.delete(NotifiedCount.self, owner: "owner")
		#expect(store.read.get(NotifiedCount.self) == nil)
	}

	@Test("e2e_unwatched_singleton_commits_while_watched_one_notifies")
	func e2e_unwatched_singleton_commits_while_watched_one_notifies() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")
		let sub = try store.subscribe(NotifiedCount.self, subscriber: subscriber)
		_ = store.takeNotifications()

		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(NotifiedCount.self, value: 1)
			try txn.insert(NotifiedShared.self, value: SharedText("hello"))
			try txn.commit()
		}

		#expect(store.read.get(NotifiedShared.self)?.value == "hello")

		#expect(store.notifications(sub).compactMap { $0.countEvent() } == [.upsert(1)])
	}

	@Test("e2e_subscribing_after_unwatched_singleton_writes_sees_later_updates")
	func e2e_subscribing_after_unwatched_singleton_writes_sees_later_updates() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")

		try store.insert(NotifiedCount.self, owner: "owner", value: 7)
		let sub = try store.subscribe(NotifiedCount.self, subscriber: subscriber)
		_ = store.takeNotifications()

		try store.insert(NotifiedCount.self, owner: "owner", value: 8)

		#expect(store.notifications(sub).compactMap { $0.countEvent() } == [.upsert(8)])
	}

	@Test("e2e_with_mut_without_change_notifies_nothing")
	func e2e_with_mut_without_change_notifies_nothing() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")
		let sub = try store.subscribe(NotifiedItems.self, subscriber: subscriber)
		try store.seedItems([1, 2])
		_ = store.takeNotifications()

		#expect(try store.update(NotifiedItems.self, owner: "owner", key: 1, { v in v.count }) == 2)

		#expect(store.notifications(sub).isEmpty)

		#expect(store.pendingNotifications.count == 0)
		#expect(store.read.get(NotifiedItems.self, key: 1) == "v1")
	}

	@Test("e2e_with_mut_writing_same_value_notifies_nothing")
	func e2e_with_mut_writing_same_value_notifies_nothing() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")
		let sub = try store.subscribe(NotifiedItems.self, subscriber: subscriber)
		try store.seedItems([1])
		_ = store.takeNotifications()

		try store.update(NotifiedItems.self, owner: "owner", key: 1, { v in v = "v1" })!

		#expect(store.notifications(sub).isEmpty)
		#expect(store.pendingNotifications.count == 0)
	}

	@Test("e2e_with_mut_changing_value_still_notifies")
	func e2e_with_mut_changing_value_still_notifies() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")
		let sub = try store.subscribe(NotifiedItems.self, subscriber: subscriber)
		try store.seedItems([1])
		_ = store.takeNotifications()

		try store.update(NotifiedItems.self, owner: "owner", key: 1, { v in v.append("!") })!

		#expect(store.notifications(sub).compactMap { $0.itemEvent() } == [.keyUpsert(1, "v1!")])
	}

	@Test("e2e_mutate_and_revert_in_one_txn_notifies_nothing")
	func e2e_mutate_and_revert_in_one_txn_notifies_nothing() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")
		let sub = try store.subscribe(NotifiedItems.self, subscriber: subscriber)
		try store.seedItems([1])
		_ = store.takeNotifications()

		try store.transaction(owner: "owner") { txn throws(StoreError) in
			do {
				try txn.update(NotifiedItems.self, key: 1, { v in v.append("!") })
				try txn.update(
					NotifiedItems.self,
					key: 1,
					{ v in
						v.removeLast()
					}
				)
			}
			try txn.commit()
		}

		#expect(store.notifications(sub).isEmpty)
		#expect(store.read.get(NotifiedItems.self, key: 1) == "v1")
	}

	@Test("e2e_iter_mut_without_mutation_notifies_nothing")
	func e2e_iter_mut_without_mutation_notifies_nothing() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")
		let sub = try store.subscribe(NotifiedItems.self, subscriber: subscriber)
		try store.seedItems([1, 2])
		_ = store.takeNotifications()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			let count = try txn.updateEach(NotifiedItems.self) { _, _ in true }
			#expect(count == 2)
			try txn.commit()
		}
		#expect(store.notifications(sub).compactMap { $0.itemEvent() } == [])
	}

	@Test("e2e_iter_mut_notifies_only_mutated_keys")
	func e2e_iter_mut_notifies_only_mutated_keys() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")
		let sub = try store.subscribe(NotifiedItems.self, subscriber: subscriber)
		try store.seedItems([1, 2, 3])
		_ = store.takeNotifications()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.updateEach(NotifiedItems.self) { key, value in
				if key == 2 { value.append("!") }
				return true
			}
			try txn.commit()
		}
		#expect(store.notifications(sub).compactMap { $0.itemEvent() } == [.keyUpsert(2, "v2!")])
	}

	@Test("e2e_values_mut_without_mutation_notifies_nothing")
	func e2e_values_mut_without_mutation_notifies_nothing() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")
		let sub = try store.subscribe(NotifiedItems.self, subscriber: subscriber)
		try store.seedItems([1, 2])
		_ = store.takeNotifications()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			var total = 0
			try txn.updateEach(NotifiedItems.self) { _, value in
				total += value.count
				return true
			}
			#expect(total == 4)
			try txn.commit()
		}
		#expect(store.notifications(sub).compactMap { $0.itemEvent() } == [])
	}

	@Test("e2e_no_op_mutation_does_not_mask_other_keys")
	func e2e_no_op_mutation_does_not_mask_other_keys() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")
		let sub = try store.subscribe(NotifiedItems.self, subscriber: subscriber)
		try store.seedItems([1, 2])
		_ = store.takeNotifications()

		try store.transaction(owner: "owner") { txn throws(StoreError) in
			do {
				try txn.update(NotifiedItems.self, key: 1, { v in v.count })
				try txn.update(NotifiedItems.self, key: 2, { v in v.append("!") })
			}
			try txn.commit()
		}

		#expect(store.notifications(sub).compactMap { $0.itemEvent() } == [.keyUpsert(2, "v2!")])
	}

	@Test("e2e_no_op_mutation_with_remove_notifies_only_remove")
	func e2e_no_op_mutation_with_remove_notifies_only_remove() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")
		let sub = try store.subscribe(NotifiedItems.self, subscriber: subscriber)
		try store.seedItems([1, 2])
		_ = store.takeNotifications()

		try store.transaction(owner: "owner") { txn throws(StoreError) in
			do {
				try txn.update(NotifiedItems.self, key: 1, { v in v.count })
				try txn.delete(NotifiedItems.self, key: 2)
			}
			try txn.commit()
		}

		#expect(store.notifications(sub).compactMap { $0.itemEvent() } == [.keyRemove(2)])
	}

	@Test("e2e_no_op_mutation_of_removed_key_notifies_only_remove")
	func e2e_no_op_mutation_of_removed_key_notifies_only_remove() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")
		let sub = try store.subscribe(NotifiedItems.self, subscriber: subscriber)
		try store.seedItems([1, 2])
		_ = store.takeNotifications()

		try store.transaction(owner: "owner") { txn throws(StoreError) in
			do {
				try txn.update(NotifiedItems.self, key: 1, { v in v.append("!") })
				try txn.delete(NotifiedItems.self, key: 1)
			}
			try txn.commit()
		}

		#expect(store.notifications(sub).compactMap { $0.itemEvent() } == [.keyRemove(1)])
	}

	@Test("e2e_no_op_mutation_of_watched_key_notifies_nothing")
	func e2e_no_op_mutation_of_watched_key_notifies_nothing() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")
		let sub = try store.subscribe(NotifiedItems.self, subscriber: subscriber, key: 1)
		try store.seedItems([1, 2])
		_ = store.takeNotifications()

		try store.transaction(owner: "owner") { txn throws(StoreError) in
			do {
				try txn.update(NotifiedItems.self, key: 1, { v in v.count })
				try txn.update(NotifiedItems.self, key: 2, { v in v.append("!") })
			}
			try txn.commit()
		}

		#expect(store.notifications(sub).isEmpty)
	}

	@Test("e2e_insert_of_identical_value_still_notifies")
	func e2e_insert_of_identical_value_still_notifies() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")
		let sub = try store.subscribe(NotifiedItems.self, subscriber: subscriber)
		try store.seedItems([1])
		_ = store.takeNotifications()

		try store.insert(NotifiedItems.self, owner: "owner", key: 1, value: "v1")

		#expect(store.notifications(sub).compactMap { $0.itemEvent() } == [.keyUpsert(1, "v1")])
	}

	@Test("e2e_no_op_mutation_after_clear_still_notifies")
	func e2e_no_op_mutation_after_clear_still_notifies() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")
		let sub = try store.subscribe(NotifiedItems.self, subscriber: subscriber)
		try store.seedItems([1])
		_ = store.takeNotifications()

		try store.transaction(owner: "owner") { txn throws(StoreError) in
			do {
				try txn.clear(NotifiedItems.self)
				try txn.insert(NotifiedItems.self, key: 2, value: "b")
				try txn.update(NotifiedItems.self, key: 2, { v in v.count })
			}
			try txn.commit()
		}

		#expect(store.notifications(sub).compactMap { $0.itemEvent() } == [.tableClear, .tableUpsert([2])])
	}
}
