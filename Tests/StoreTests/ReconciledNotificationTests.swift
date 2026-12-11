// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from ts_kv_store and ts_kv_store_tokio at dc90642ca6037ac0d14fff19b1ef70ff772f1005.
import Testing

@testable import Store

@Suite("ts_kv_store_tokio::tests")
struct ReconciledNotificationTests {
	private func insert(
		_ store: KVStore<ManualClock>,
		key: UInt32,
		value: String
	) async throws(StoreError) {
		try await store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(NotifiedItems.self, key: key, value: value)
			try txn.commit()
		}
	}

	private func count(
		_ store: KVStore<ManualClock>,
		value: UInt64
	) async throws(StoreError) {
		try await store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(NotifiedCount.self, value: value)
			try txn.commit()
		}
	}

	@Test("table_subscription_receives_events")
	func tableEvents() async throws {
		let store = KVStore(clock: ManualClock(), channelCapacity: 2, retryInterval: .milliseconds(5), retryLimit: 3)
		try await store.withSubscriber(owner: "owner") { subscriber, stream async throws(StoreError) in
			_ = try await store.subscribe(NotifiedItems.self, subscriber: subscriber)
			try await insert(store, key: 1, value: "a")
			try await insert(store, key: 2, value: "b")
			await store.finishNotifications()
			var iterator = stream.makeAsyncIterator()
			#expect(await iterator.next()?.itemEvent() == .tableUpsert([1]))
			#expect(await iterator.next()?.itemEvent() == .keyUpsert(2, "b"))
			#expect(await iterator.next() == nil)
		}
	}

	@Test("singleton_subscription_receives_updates")
	func singletonEvents() async throws {
		let store = KVStore(clock: ManualClock(), channelCapacity: 2, retryInterval: .milliseconds(5), retryLimit: 3)
		try await store.withSubscriber(owner: "owner") { subscriber, stream async throws(StoreError) in
			_ = try await store.subscribe(NotifiedCount.self, subscriber: subscriber)
			try await count(store, value: 7)
			await store.finishNotifications()
			var iterator = stream.makeAsyncIterator()
			#expect(await iterator.next()?.countEvent() == .upsert(7))
			#expect(await iterator.next() == nil)
		}
	}

	@Test("global_subscription_sees_table_and_singleton")
	func globalEvents() async throws {
		let store = KVStore(clock: ManualClock(), channelCapacity: 2, retryInterval: .milliseconds(5), retryLimit: 3)
		try await store.withSubscriber(owner: "owner") { subscriber, stream async throws(StoreError) in
			_ = try await store.subscribeGlobal(subscriber: subscriber)
			try await insert(store, key: 1, value: "a")
			try await count(store, value: 9)
			await store.finishNotifications()
			var iterator = stream.makeAsyncIterator()
			#expect(await iterator.next()?.itemEvent() == .tableUpsert([1]))
			#expect(await iterator.next()?.countEvent() == .upsert(9))
			#expect(await iterator.next() == nil)
		}
	}

	@Test("subscribe_singleton_and_notify_sends_current_value")
	func currentValue() async throws {
		let store = KVStore(clock: ManualClock(), channelCapacity: 2, retryInterval: .milliseconds(5), retryLimit: 3)
		try await count(store, value: 5)
		try await store.withSubscriber(owner: "owner") { subscriber, stream async throws(StoreError) in
			_ = try await store.subscribe(NotifiedCount.self, subscriber: subscriber, notifyCurrent: true)
			await store.finishNotifications()
			var iterator = stream.makeAsyncIterator()
			#expect(await iterator.next()?.countEvent() == .upsert(5))
			#expect(await iterator.next() == nil)
		}
	}

	@Test("unsubscribe_table_stops_notifications")
	func unsubscribeTable() async throws {
		try await unsubscribe(kind: 0)
	}

	@Test("unsubscribe_global_stops_notifications")
	func unsubscribeGlobal() async throws {
		try await unsubscribe(kind: 1)
	}

	@Test("unsubscribe_singleton_stops_notifications")
	func unsubscribeSingleton() async throws {
		try await unsubscribe(kind: 2)
	}

	private func unsubscribe(kind: Int) async throws(StoreError) {
		let store = KVStore(clock: ManualClock(), channelCapacity: 2, retryInterval: .milliseconds(5), retryLimit: 3)
		try await store.withSubscriber(owner: "owner") { subscriber, stream async throws(StoreError) in
			let subscription: Subscription
			switch kind {
			case 0: subscription = try await store.subscribe(NotifiedItems.self, subscriber: subscriber)
			case 1: subscription = try await store.subscribeGlobal(subscriber: subscriber)
			default: subscription = try await store.subscribe(NotifiedCount.self, subscriber: subscriber)
			}
			if kind == 0 { try await insert(store, key: 1, value: "a") } else { try await count(store, value: 1) }
			var iterator = stream.makeAsyncIterator()
			let first = await iterator.next()
			if kind == 0 {
				#expect(first?.itemEvent() == .tableUpsert([1]))
			} else {
				#expect(first?.countEvent() == .upsert(1))
			}
			switch kind {
			case 0: await store.unsubscribe(NotifiedItems.self, subscription: subscription)
			case 1: await store.unsubscribeGlobal(subscription)
			default: await store.unsubscribe(NotifiedCount.self, subscription: subscription)
			}
			if kind == 0 { try await insert(store, key: 2, value: "b") } else { try await count(store, value: 2) }
			// Finish after the synchronous actor writes, so absence is deterministic.
			await store.finishNotifications()
			#expect(await iterator.next() == nil)
		}
	}

	@Test("two_subscribers_each_receive")
	func twoSubscribers() async throws {
		let store = KVStore(clock: ManualClock(), channelCapacity: 2, retryInterval: .milliseconds(5), retryLimit: 3)
		try await store.withSubscriber(owner: "owner") { a, streamA async throws(StoreError) in
			try await store.withSubscriber(owner: "owner") { b, streamB async throws(StoreError) in
				_ = try await store.subscribe(NotifiedCount.self, subscriber: a)
				_ = try await store.subscribe(NotifiedCount.self, subscriber: b)
				try await count(store, value: 7)
				await store.finishNotifications()
				var iteratorA = streamA.makeAsyncIterator()
				var iteratorB = streamB.makeAsyncIterator()
				#expect(await iteratorA.next()?.countEvent() == .upsert(7))
				#expect(await iteratorB.next()?.countEvent() == .upsert(7))
			}
		}
	}

	@Test("dropping_subscriber_removes_it_and_leaves_others_working")
	func scopedSubscriber() async throws {
		let store = KVStore(clock: ManualClock(), channelCapacity: 2, retryInterval: .milliseconds(5), retryLimit: 3)
		try await store.withSubscriber(owner: "owner") { kept, stream async throws(StoreError) in
			_ = try await store.subscribe(NotifiedCount.self, subscriber: kept)
			try await store.withSubscriber(owner: "owner") { gone, _ async throws(StoreError) in
				_ = try await store.subscribe(NotifiedCount.self, subscriber: gone)
				#expect(await store.subscriberCount == 2)
			}
			#expect(await store.subscriberCount == 1)
			try await count(store, value: 7)
			await store.finishNotifications()
			var iterator = stream.makeAsyncIterator()
			#expect(await iterator.next()?.countEvent() == .upsert(7))
		}
	}

	@Test("backpressure_delivers_everything_in_order")
	func backpressure() async throws {
		let store = KVStore(clock: ManualClock(), channelCapacity: 2, retryInterval: .milliseconds(5), retryLimit: 3)
		try await insert(store, key: 0, value: "v0")
		try await store.withSubscriber(owner: "owner") { subscriber, stream async throws(StoreError) in
			_ = try await store.subscribe(NotifiedItems.self, subscriber: subscriber)
			for key: UInt32 in 1...6 { try await insert(store, key: key, value: "v\(key)") }
			var iterator = stream.makeAsyncIterator()
			for key: UInt32 in 1...6 {
				#expect(await iterator.next()?.itemEvent() == .keyUpsert(key, "v\(key)"))
				await store.flushNotifications()
			}
			#expect(await store.subscriberCount == 1)
		}
	}

	@Test("write_burst_does_not_drop_a_live_subscriber")
	func writeBurst() async throws {
		let store = KVStore(clock: ManualClock(), channelCapacity: 2, retryInterval: .milliseconds(5), retryLimit: 3)
		try await insert(store, key: 0, value: "v0")
		try await store.withSubscriber(owner: "owner") { subscriber, stream async throws(StoreError) in
			_ = try await store.subscribe(NotifiedItems.self, subscriber: subscriber)
			for key: UInt32 in 1...10 {
				try await insert(store, key: key, value: "v\(key)")
				await store.flushNotifications()
			}
			_ = try await store.subscribeGlobal(subscriber: subscriber)
			var iterator = stream.makeAsyncIterator()
			#expect(await iterator.next()?.itemEvent() == .keyUpsert(1, "v1"))
		}
	}

	@Test("slow_subscriber_is_dropped_and_cannot_resubscribe")
	func slowSubscriber() async throws {
		let clock = ManualClock()
		let store = KVStore(clock: clock, channelCapacity: 2, retryInterval: .milliseconds(5), retryLimit: 3)
		try await insert(store, key: 0, value: "v0")
		try await store.withSubscriber(owner: "owner") { subscriber, stream async throws(StoreError) in
			_ = try await store.subscribe(NotifiedItems.self, subscriber: subscriber)
			for key: UInt32 in 1...3 { try await insert(store, key: key, value: "v\(key)") }
			for _ in 0..<5 {
				await clock.advance(by: .milliseconds(5))
				await store.flushNotifications()
			}
			await #expect(throws: StoreError.unknownSubscriber) {
				try await store.subscribeGlobal(subscriber: subscriber)
			}
			var drained = 0
			for await _ in stream { drained += 1 }
			#expect(drained == 2)
		}
	}

	@Test("ts_kv_store::pub_sub::tests::e2e_remove_then_reinsert_in_one_txn_notifies_upsert")
	func removeReinsertNotification() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		let subscriber = store.registerSubscriber(owner: "owner")
		let subscription = try store.subscribe(NotifiedItems.self, subscriber: subscriber)
		try store.seedItems([1])
		store.pendingNotifications.removeAll()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.delete(NotifiedItems.self, key: 1)
			try txn.insert(NotifiedItems.self, key: 1, value: "new")
			try txn.commit()
		}
		#expect(store.notifications(subscription).map { $0.itemEvent() } == [.keyUpsert(1, "new")])
	}
}
