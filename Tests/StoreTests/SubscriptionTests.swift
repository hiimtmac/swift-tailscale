// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from ts_kv_store at b44db0da2dc2cc4becd58d1337e81267cf426e17.

import Testing

@testable import Store

struct SubscriptionTests {
	@Test("ts_kv_store::pub_sub::collect::tests::push_transitions_none_one_many")
	func push_transitions_none_one_many() throws {
		var events: [UInt32: WatchedEvent<String>] = [:]
		#expect(TableChanges<NotifiedItems>.process(events).isEmpty)
		events[1] = .upsert("a")
		#expect(TableChanges<NotifiedItems>.process(events) == [.keyUpsert(1, "a")])
		events[2] = .upsert("b")
		#expect(TableChanges<NotifiedItems>.process(events).map { $0.normalized() } == [.tableUpsert([1, 2])])
		events[3] = .upsert("c")
		#expect(
			TableChanges<NotifiedItems>.process(events).map { $0.normalized() } == [.tableUpsert([1, 2, 3])]
		)
	}

	@Test("ts_kv_store::pub_sub::collect::tests::force_many_always_produces_many")
	func force_many_always_produces_many() throws {
		#expect(TableChanges<NotifiedItems>.process([1: .keyOnlyUpsert]) == [.tableUpsert([1])])
		#expect(
			TableChanges<NotifiedItems>.process([1: .upsert("a"), 2: .keyOnlyUpsert]).map { $0.normalized() } == [
				.tableUpsert([1, 2])
			]
		)
		#expect(
			TableChanges<NotifiedItems>.process([1: .upsert("a"), 2: .keyOnlyUpsert, 3: .keyOnlyUpsert])
				.map { $0.normalized() } == [.tableUpsert([1, 2, 3])]
		)
	}

	@Test("ts_kv_store::pub_sub::tests::process_events_empty")
	func process_events_empty() throws {
		let result = TableChanges<NotifiedItems>.process([:]).map { $0.normalized() }
		#expect(result == [])
	}

	@Test("ts_kv_store::pub_sub::tests::process_events_single_upsert_is_key_upsert")
	func process_events_single_upsert_is_key_upsert() throws {
		let result = TableChanges<NotifiedItems>.process([1: .upsert("a")]).map { $0.normalized() }
		#expect(result == [.keyUpsert(1, "a")])
	}

	@Test("ts_kv_store::pub_sub::tests::process_events_many_upserts_are_table_upsert")
	func process_events_many_upserts_are_table_upsert() throws {
		let result = TableChanges<NotifiedItems>.process([1: .upsert("a"), 2: .upsert("b")]).map { $0.normalized() }
		#expect(result == [.tableUpsert([1, 2])])
	}

	@Test("ts_kv_store::pub_sub::tests::process_events_single_remove_is_key_remove")
	func process_events_single_remove_is_key_remove() throws {
		let result = TableChanges<NotifiedItems>.process([1: .remove]).map { $0.normalized() }
		#expect(result == [.keyRemove(1)])
	}

	@Test("ts_kv_store::pub_sub::tests::process_events_many_removes_are_table_remove")
	func process_events_many_removes_are_table_remove() throws {
		let result = TableChanges<NotifiedItems>.process([1: .remove, 2: .remove]).map { $0.normalized() }
		#expect(result == [.tableRemove([1, 2])])
	}

	@Test("ts_kv_store::pub_sub::tests::process_events_single_init_is_table_upsert")
	func process_events_single_init_is_table_upsert() throws {
		let result = TableChanges<NotifiedItems>.process([1: .keyOnlyUpsert]).map { $0.normalized() }
		#expect(result == [.tableUpsert([1])])
	}

	@Test("ts_kv_store::pub_sub::tests::process_events_init_and_upsert_coalesce_to_table_upsert")
	func process_events_init_and_upsert_coalesce_to_table_upsert() throws {
		let result = TableChanges<NotifiedItems>.process([1: .keyOnlyUpsert, 2: .upsert("b")]).map { $0.normalized() }
		#expect(result == [.tableUpsert([1, 2])])
	}

	@Test("ts_kv_store::pub_sub::tests::process_events_clear_is_table_clear")
	func process_events_clear_is_table_clear() throws {
		let result = TableChanges<NotifiedItems>.process([1: .clear]).map { $0.normalized() }
		#expect(result == [.tableClear])
	}

	@Test("ts_kv_store::pub_sub::tests::process_events_filter_selects_only_matching_key")
	func process_events_filter_selects_only_matching_key() throws {
		let events: [UInt32: WatchedEvent<String>] = [1: .upsert("a"), 2: .upsert("b")]
		#expect(TableChanges<NotifiedItems>.process(events, key: 1) == [.keyUpsert(1, "a")])
		#expect(TableChanges<NotifiedItems>.process(events, key: 3).isEmpty)
	}

	@Test("ts_kv_store::pub_sub::tests::notifications_default_is_empty")
	func notifications_default_is_empty() throws {
		let batch: NotificationBatch = [:]
		#expect(batch.isEmpty)
	}

	@Test("ts_kv_store::pub_sub::tests::notifications_append_accumulates_per_subscription")
	func notifications_append_accumulates_per_subscription() throws {
		var batch: NotificationBatch = [:]
		let a = Subscription(rawValue: 1, subscriber: Subscriber(rawValue: 1))
		let b = Subscription(rawValue: 2, subscriber: Subscriber(rawValue: 2))
		batch[a, default: []].append(.table(NotifiedItems.self, .tableClear))
		batch[a, default: []].append(.table(NotifiedItems.self, .keyRemove(7)))
		batch[b, default: []].append(.table(NotifiedItems.self, .tableClear))
		#expect(batch[a]?.count == 2)
		#expect(batch[a]?[0].table(NotifiedItems.self) == .tableClear)
		#expect(batch[a]?[1].table(NotifiedItems.self) == .keyRemove(7))
		#expect(batch[b]?.count == 1)
	}

	@Test("ts_kv_store::pub_sub::tests::register_subscriber_yields_distinct_ids")
	func register_subscriber_yields_distinct_ids() throws {
		var subs = StoreSubscriptions(enabled: true)
		let a = subs.register(owner: "owner")
		let b = subs.register(owner: "owner")
		#expect(a != b)
	}

	@Test("ts_kv_store::pub_sub::tests::register_subscription_rejects_unknown_subscriber")
	func register_subscription_rejects_unknown_subscriber() throws {
		var subs = StoreSubscriptions(enabled: true)
		#expect(throws: StoreError.unknownSubscriber) {
			try subs.subscribe(subscriber: Subscriber(rawValue: 1), filter: SubscriptionFilter())
		}
	}

	@Test("ts_kv_store::pub_sub::tests::register_subscription_carries_its_subscriber")
	func register_subscription_carries_its_subscriber() throws {
		var subs = StoreSubscriptions(enabled: true)
		let subscriber = subs.register(owner: "owner")
		let sub = try subs.subscribe(subscriber: subscriber, filter: SubscriptionFilter())
		#expect(sub.subscriber == subscriber)
	}

	@Test("ts_kv_store::pub_sub::tests::register_subscription_holds_the_subscribers_lock")
	func register_subscription_holds_the_subscribers_lock() throws {
		var subs = StoreSubscriptions(enabled: true)
		let subscriber = subs.register(owner: "owner")
		let sub = try subs.subscribe(subscriber: subscriber, filter: SubscriptionFilter())
		// Registration and removal are synchronous mutations of the same actor-owned value.
		subs.remove(subscriber)
		#expect(subs.filters[sub] == nil)
		#expect(subs.subscribers[subscriber] == nil)
	}

	@Test("ts_kv_store::pub_sub::tests::global_subscription_receives_table_events")
	func global_subscription_receives_table_events() throws {
		var subs = StoreSubscriptions(enabled: true)
		let subscriber = subs.register(owner: "owner")
		let sub = try subs.subscribe(subscriber: subscriber, filter: SubscriptionFilter())
		let map = subs.collect(NotifiedItems.self, events: [1: .upsert("a")])
		#expect(map[sub]?[0].table(NotifiedItems.self) == .keyUpsert(1, "a"))
	}

	@Test("ts_kv_store::pub_sub::tests::whole_table_subscription_receives_all_keys")
	func whole_table_subscription_receives_all_keys() throws {
		var subs = StoreSubscriptions(enabled: true)
		let subscriber = subs.register(owner: "owner")
		let sub = try subs.subscribe(
			subscriber: subscriber,
			filter: SubscriptionFilter(collection: ObjectIdentifier(NotifiedItems.self))
		)
		let map = subs.collect(NotifiedItems.self, events: [1: .upsert("a"), 2: .upsert("b")])
		#expect(map[sub]?.compactMap { $0.itemEvent() } == [.tableUpsert([1, 2])])
	}

	@Test("ts_kv_store::pub_sub::tests::single_key_subscription_filters_other_keys")
	func single_key_subscription_filters_other_keys() throws {
		var subs = StoreSubscriptions(enabled: true)
		let subscriber = subs.register(owner: "owner")
		let sub = try subs.subscribe(
			subscriber: subscriber,
			filter: SubscriptionFilter(collection: ObjectIdentifier(NotifiedItems.self), key: UInt32(1))
		)
		let map = subs.collect(NotifiedItems.self, events: [1: .upsert("a"), 2: .upsert("b")])
		#expect(map[sub]?.compactMap { $0.itemEvent() } == [.keyUpsert(1, "a")])
	}

	@Test("ts_kv_store::pub_sub::tests::removed_table_subscription_receives_nothing")
	func removed_table_subscription_receives_nothing() throws {
		var subs = StoreSubscriptions(enabled: true)
		let subscriber = subs.register(owner: "owner")
		let sub = try subs.subscribe(
			subscriber: subscriber,
			filter: SubscriptionFilter(collection: ObjectIdentifier(NotifiedItems.self))
		)
		subs.unsubscribe(sub, collection: ObjectIdentifier(NotifiedItems.self))
		let map = subs.collect(NotifiedItems.self, events: [1: .upsert("a")])
		#expect(map.isEmpty)
	}

	@Test("ts_kv_store::pub_sub::tests::singleton_subscription_receives_upsert_and_remove")
	func singleton_subscription_receives_upsert_and_remove() throws {
		var subs = StoreSubscriptions(enabled: true)
		let subscriber = subs.register(owner: "owner")
		let sub = try subs.subscribe(
			subscriber: subscriber,
			filter: SubscriptionFilter(collection: ObjectIdentifier(NotifiedCount.self))
		)
		let upsert = subs.collect(NotifiedCount.self, event: .upsert(5))
		let remove = subs.collect(NotifiedCount.self, event: .remove)
		#expect(upsert[sub]?[0].singleton(NotifiedCount.self) == .upsert(5))
		#expect(remove[sub]?[0].singleton(NotifiedCount.self) == .remove)
	}

	@Test("ts_kv_store::pub_sub::tests::global_subscription_receives_singleton_events")
	func global_subscription_receives_singleton_events() throws {
		var subs = StoreSubscriptions(enabled: true)
		let subscriber = subs.register(owner: "owner")
		let sub = try subs.subscribe(subscriber: subscriber, filter: SubscriptionFilter())
		let map = subs.collect(NotifiedCount.self, event: .upsert(5))
		#expect(map[sub]?[0].singleton(NotifiedCount.self) == .upsert(5))
	}

	@Test("ts_kv_store::pub_sub::tests::removed_global_subscription_receives_nothing")
	func removed_global_subscription_receives_nothing() throws {
		var subs = StoreSubscriptions(enabled: true)
		let subscriber = subs.register(owner: "owner")
		let sub = try subs.subscribe(subscriber: subscriber, filter: SubscriptionFilter())
		subs.unsubscribe(sub, collection: nil)
		let map = subs.collect(NotifiedItems.self, events: [1: .upsert("a")])
		#expect(map.isEmpty)
		#expect(subs.collect(NotifiedCount.self, event: .upsert(5)).isEmpty)
	}

	@Test("ts_kv_store::pub_sub::tests::removed_singleton_subscription_receives_nothing")
	func removed_singleton_subscription_receives_nothing() throws {
		var subs = StoreSubscriptions(enabled: true)
		let subscriber = subs.register(owner: "owner")
		let sub = try subs.subscribe(
			subscriber: subscriber,
			filter: SubscriptionFilter(collection: ObjectIdentifier(NotifiedCount.self))
		)
		subs.unsubscribe(sub, collection: ObjectIdentifier(NotifiedCount.self))
		#expect(subs.collect(NotifiedCount.self, event: .upsert(5)).isEmpty)
	}

	@Test("ts_kv_store::pub_sub::tests::key_subscription_with_no_matching_events_has_no_entry")
	func key_subscription_with_no_matching_events_has_no_entry() throws {
		var subs = StoreSubscriptions(enabled: true)
		let subscriber = subs.register(owner: "owner")
		let sub = try subs.subscribe(
			subscriber: subscriber,
			filter: SubscriptionFilter(collection: ObjectIdentifier(NotifiedItems.self), key: UInt32(1))
		)
		let map = subs.collect(NotifiedItems.self, events: [2: .upsert("b")])
		#expect(map[sub] == nil)
		#expect(map.isEmpty)
	}

	@Test("ts_kv_store::pub_sub::tests::removed_subscriber_receives_nothing")
	func removed_subscriber_receives_nothing() throws {
		var subs = StoreSubscriptions(enabled: true)
		let gone = subs.register(owner: "owner")
		let kept = subs.register(owner: "owner")
		var all: [Subscriber: [Subscription]] = [:]
		for subscriber in [gone, kept] {
			for filter in [
				SubscriptionFilter(),
				SubscriptionFilter(collection: ObjectIdentifier(NotifiedCount.self)),
				SubscriptionFilter(collection: ObjectIdentifier(NotifiedItems.self)),
				SubscriptionFilter(collection: ObjectIdentifier(NotifiedItems.self), key: UInt32(1)),
			] {
				try all[subscriber, default: []].append(
					subs.subscribe(subscriber: subscriber, filter: filter)
				)
			}
		}
		subs.remove(gone)
		var map = subs.collect(NotifiedItems.self, events: [1: .upsert("a")])
		for (sub, events) in subs.collect(NotifiedCount.self, event: .upsert(5)) {
			map[sub, default: []].append(contentsOf: events)
		}
		for sub in all[gone]! { #expect(map[sub] == nil) }
		for sub in all[kept]! { #expect(map[sub]?.isEmpty == false) }
	}

	@Test("ts_kv_store::pub_sub::tests::removed_subscriber_cannot_subscribe_again")
	func removed_subscriber_cannot_subscribe_again() throws {
		var subs = StoreSubscriptions(enabled: true)
		let subscriber = subs.register(owner: "owner")
		subs.remove(subscriber)
		for filter in [
			SubscriptionFilter(),
			SubscriptionFilter(collection: ObjectIdentifier(NotifiedCount.self)),
			SubscriptionFilter(collection: ObjectIdentifier(NotifiedItems.self)),
			SubscriptionFilter(collection: ObjectIdentifier(NotifiedItems.self), key: UInt32(1)),
		] {
			#expect(throws: StoreError.unknownSubscriber) {
				try subs.subscribe(subscriber: subscriber, filter: filter)
			}
		}
	}

	@Test("ts_kv_store::pub_sub::tests::removing_an_unknown_subscriber_is_a_no_op")
	func removing_an_unknown_subscriber_is_a_no_op() throws {
		var subs = StoreSubscriptions(enabled: true)
		let subscriber = subs.register(owner: "owner")
		let sub = try subs.subscribe(
			subscriber: subscriber,
			filter: SubscriptionFilter(collection: ObjectIdentifier(NotifiedItems.self))
		)
		subs.remove(Subscriber(rawValue: 99))
		let removed = subs.register(owner: "owner")
		subs.remove(removed)
		subs.remove(removed)
		let map = subs.collect(NotifiedItems.self, events: [1: .upsert("a")])
		#expect(map[sub]?.isEmpty == false)
	}

	@Test("ts_kv_store::pub_sub::tests::has_subscribers_false_after_removing_subscriber")
	func has_subscribers_false_after_removing_subscriber() throws {
		var subs = StoreSubscriptions(enabled: true)
		let subscriber = subs.register(owner: "owner")
		let sub = try subs.subscribe(subscriber: subscriber, filter: SubscriptionFilter())
		let single = try subs.subscribe(
			subscriber: subscriber,
			filter: SubscriptionFilter(collection: ObjectIdentifier(NotifiedCount.self))
		)
		let table = try subs.subscribe(
			subscriber: subscriber,
			filter: SubscriptionFilter(collection: ObjectIdentifier(NotifiedItems.self))
		)
		subs.remove(subscriber)
		#expect(!subs.hasSubscribers(ObjectIdentifier(NotifiedItems.self)))
		#expect(!subs.hasSubscribers(ObjectIdentifier(NotifiedCount.self)))
		#expect(subs.filters[sub] == nil && subs.filters[single] == nil && subs.filters[table] == nil)
	}

	@Test("ts_kv_store::pub_sub::tests::has_subscribers_false_when_no_subscriptions")
	func has_subscribers_false_when_no_subscriptions() throws {
		let subs = StoreSubscriptions(enabled: true)
		#expect(!subs.hasSubscribers(ObjectIdentifier(NotifiedItems.self)))
		#expect(!subs.hasSubscribers(ObjectIdentifier(NotifiedCount.self)))
	}

	@Test("ts_kv_store::pub_sub::tests::has_subscribers_true_for_whole_table_subscription")
	func has_subscribers_true_for_whole_table_subscription() throws {
		var subs = StoreSubscriptions(enabled: true)
		let subscriber = subs.register(owner: "owner")
		let sub = try subs.subscribe(
			subscriber: subscriber,
			filter: SubscriptionFilter(collection: ObjectIdentifier(NotifiedItems.self))
		)
		#expect(subs.hasSubscribers(ObjectIdentifier(NotifiedItems.self)))
		#expect(!subs.hasSubscribers(ObjectIdentifier(Plain.self)))
		#expect(!subs.hasSubscribers(ObjectIdentifier(NotifiedCount.self)))
		#expect(sub.subscriber == subscriber)
	}

	@Test("ts_kv_store::pub_sub::tests::has_subscribers_true_for_key_subscription")
	func has_subscribers_true_for_key_subscription() throws {
		var subs = StoreSubscriptions(enabled: true)
		let subscriber = subs.register(owner: "owner")
		let sub = try subs.subscribe(
			subscriber: subscriber,
			filter: SubscriptionFilter(collection: ObjectIdentifier(NotifiedItems.self), key: UInt32(1))
		)
		#expect(subs.hasSubscribers(ObjectIdentifier(NotifiedItems.self)))
		#expect(!subs.hasSubscribers(ObjectIdentifier(Plain.self)))
		#expect(sub.subscriber == subscriber)
	}

	@Test("ts_kv_store::pub_sub::tests::has_subscribers_true_for_global_subscription")
	func has_subscribers_true_for_global_subscription() throws {
		var subs = StoreSubscriptions(enabled: true)
		let subscriber = subs.register(owner: "owner")
		let sub = try subs.subscribe(subscriber: subscriber, filter: SubscriptionFilter())
		#expect(subs.hasSubscribers(ObjectIdentifier(NotifiedItems.self)))
		#expect(subs.hasSubscribers(ObjectIdentifier(Plain.self)))
		#expect(subs.hasSubscribers(ObjectIdentifier(NotifiedCount.self)))
		#expect(subs.hasSubscribers(ObjectIdentifier(NotifiedShared.self)))
		#expect(sub.subscriber == subscriber)
	}

	@Test(
		"ts_kv_store::pub_sub::tests::has_subscribers_false_after_removing_whole_table_subscription"
	)
	func has_subscribers_false_after_removing_whole_table_subscription() throws {
		var subs = StoreSubscriptions(enabled: true)
		let subscriber = subs.register(owner: "owner")
		let sub = try subs.subscribe(
			subscriber: subscriber,
			filter: SubscriptionFilter(collection: ObjectIdentifier(NotifiedItems.self))
		)
		subs.unsubscribe(sub, collection: ObjectIdentifier(NotifiedItems.self))
		#expect(!subs.hasSubscribers(ObjectIdentifier(NotifiedItems.self)))
	}

	@Test(
		"ts_kv_store::pub_sub::tests::has_subscribers_over_approximates_after_removing_key_subscription"
	)
	func has_subscribers_over_approximates_after_removing_key_subscription() throws {
		var subs = StoreSubscriptions(enabled: true)
		let subscriber = subs.register(owner: "owner")
		let sub = try subs.subscribe(
			subscriber: subscriber,
			filter: SubscriptionFilter(collection: ObjectIdentifier(NotifiedItems.self), key: UInt32(1))
		)
		subs.unsubscribe(sub, collection: ObjectIdentifier(NotifiedItems.self))
		// Swift removes the metadata entirely; Rust permits this query to over-approximate.
		#expect(!subs.hasSubscribers(ObjectIdentifier(NotifiedItems.self)))
		let map = subs.collect(NotifiedItems.self, events: [1: .upsert("a")])
		#expect(map.isEmpty)
	}

	@Test("ts_kv_store::pub_sub::tests::has_subscribers_false_after_removing_global_subscription")
	func has_subscribers_false_after_removing_global_subscription() throws {
		var subs = StoreSubscriptions(enabled: true)
		let subscriber = subs.register(owner: "owner")
		let sub = try subs.subscribe(subscriber: subscriber, filter: SubscriptionFilter())
		subs.unsubscribe(sub, collection: nil)
		#expect(!subs.hasSubscribers(ObjectIdentifier(NotifiedItems.self)))
		#expect(!subs.hasSubscribers(ObjectIdentifier(NotifiedCount.self)))
	}

	@Test("ts_kv_store::pub_sub::tests::has_singleton_subscribers_is_per_singleton")
	func has_singleton_subscribers_is_per_singleton() throws {
		var subs = StoreSubscriptions(enabled: true)
		let subscriber = subs.register(owner: "owner")
		let sub = try subs.subscribe(
			subscriber: subscriber,
			filter: SubscriptionFilter(collection: ObjectIdentifier(NotifiedCount.self))
		)
		#expect(subs.hasSubscribers(ObjectIdentifier(NotifiedCount.self)))
		#expect(!subs.hasSubscribers(ObjectIdentifier(NotifiedShared.self)))
		#expect(!subs.hasSubscribers(ObjectIdentifier(NotifiedItems.self)))
		#expect(sub.subscriber == subscriber)
	}

	@Test("ts_kv_store::pub_sub::tests::has_singleton_subscribers_false_after_removal")
	func has_singleton_subscribers_false_after_removal() throws {
		var subs = StoreSubscriptions(enabled: true)
		let subscriber = subs.register(owner: "owner")
		let sub = try subs.subscribe(
			subscriber: subscriber,
			filter: SubscriptionFilter(collection: ObjectIdentifier(NotifiedCount.self))
		)
		subs.unsubscribe(sub, collection: ObjectIdentifier(NotifiedCount.self))
		#expect(!subs.hasSubscribers(ObjectIdentifier(NotifiedCount.self)))
	}

	@Test("ts_kv_store::pub_sub::tests::has_subscribers_true_while_any_subscription_remains")
	func has_subscribers_true_while_any_subscription_remains() throws {
		var subs = StoreSubscriptions(enabled: true)
		let subscriber = subs.register(owner: "owner")
		let gone = try subs.subscribe(
			subscriber: subscriber,
			filter: SubscriptionFilter(collection: ObjectIdentifier(NotifiedItems.self))
		)
		let kept = try subs.subscribe(
			subscriber: subscriber,
			filter: SubscriptionFilter(collection: ObjectIdentifier(NotifiedItems.self))
		)
		subs.unsubscribe(gone, collection: ObjectIdentifier(NotifiedItems.self))
		#expect(subs.hasSubscribers(ObjectIdentifier(NotifiedItems.self)))
		#expect(subs.filters[kept] != nil)
	}

	@Test("ts_kv_store::pub_sub::tests::notify_forwards_to_notifier")
	func notify_forwards_to_notifier() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")
		let sub = try store.subscribe(NotifiedItems.self, subscriber: subscriber)
		try store.insert(NotifiedItems.self, owner: "owner", key: 1, value: "a")
		_ = store.takeNotifications()
		try store.clear(NotifiedItems.self, owner: "owner")
		#expect(store.pendingNotifications.count == 1)
		#expect(store.notifications(sub).compactMap { $0.itemEvent() } == [.tableClear])
	}
}

extension TableEvent where Key == UInt32, Value == String {
	fileprivate func normalized() -> TableEvent<UInt32, String> {
		switch self {
		case .tableUpsert(let keys): return .tableUpsert(keys.sorted())
		case .tableRemove(let keys): return .tableRemove(keys.sorted())
		default: return self
		}
	}
}
