// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from ts_kv_store at b44db0da2dc2cc4becd58d1337e81267cf426e17.

import Testing

@testable import Store

@Suite("Store actor isolation and notification delivery")
struct StoreConcurrencyTests {
	@Test("ts_kv_store::transactions::test::try_begin_transaction_none_while_rw_txn_active")
	func concurrentWriters() async throws {
		let store = KVStore(clock: ContinuousClock())
		try await store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(Count.self, value: 0)
			try txn.commit()
		}
		await withTaskGroup(of: Void.self) { group in
			for _ in 0..<100 {
				group.addTask {
					do {
						try await store.transaction(owner: "owner") { txn throws(StoreError) in
							let value = txn.read.get(Count.self)!
							try txn.insert(Count.self, value: value + 1)
							try txn.commit()
						}
					} catch {
						Issue.record(error)
					}
				}
			}
		}
		#expect(await store.snapshot().get(Count.self) == 100)
	}

	@Test("ts_kv_store::transactions::test::try_begin_ro_transaction_none_while_rw_txn_active")
	func readersObserveWholeTransactions() async {
		let store = KVStore(clock: ContinuousClock())
		await withTaskGroup(of: Void.self) { group in
			group.addTask {
				for value: UInt64 in 0..<100 {
					do {
						try await store.transaction(owner: "owner") { txn throws(StoreError) in
							try txn.insert(Count.self, value: value)
							try txn.insert(Counters.self, key: 1, value: value)
							try txn.commit()
						}
					} catch {
						Issue.record(error)
					}
				}
			}
			group.addTask {
				for _ in 0..<100 {
					let snapshot = await store.snapshot()
					#expect(snapshot.get(Count.self) == snapshot.get(Counters.self, key: 1))
				}
			}
		}
	}

	@Test("ts_kv_store::transactions::test::try_begin_transaction_none_while_ro_txn_active")
	func readSnapshotRetainsIsolation() async throws {
		let store = KVStore(clock: ContinuousClock())
		try await store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(Count.self, value: 1)
			try txn.commit()
		}
		let read = await store.snapshot()
		try await store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(Count.self, value: 2)
			try txn.commit()
		}
		#expect(read.get(Count.self) == 1)
		#expect(await store.snapshot().get(Count.self) == 2)
	}

	@Test("bounded delivery preserves commit order under backpressure")
	func deliveryOrder() async throws {
		let clock = ManualClock()
		let store = KVStore(
			clock: clock,
			channelCapacity: 2,
			retryInterval: .milliseconds(5),
			retryLimit: 3
		)
		try await store.withSubscriber(owner: "owner") { subscriber, stream async throws(StoreError) in
			_ = try await store.subscribe(NotifiedCount.self, subscriber: subscriber)
			for value: UInt64 in 0..<5 {
				try await store.transaction(owner: "owner") { txn throws(StoreError) in
					try txn.insert(NotifiedCount.self, value: value)
					try txn.commit()
				}
			}
			// Immediate retries at the same instant do not exhaust the retry allowance.
			#expect(await store.subscriberCount == 1)
			var iterator = stream.makeAsyncIterator()
			for value: UInt64 in 0..<5 {
				let event = await iterator.next()
				#expect(event?.singleton(NotifiedCount.self) == .upsert(value))
				await store.flushNotifications()
			}
		}
		#expect(await store.subscriberCount == 0)
	}

	@Test("stalled subscribers expire only after spaced failures")
	func stalledReceiver() async throws {
		let clock = ManualClock()
		let store = KVStore(
			clock: clock,
			channelCapacity: 2,
			retryInterval: .milliseconds(5),
			retryLimit: 3
		)
		try await store.withSubscriber(owner: "owner") { subscriber, stream async throws(StoreError) in
			_ = try await store.subscribe(NotifiedCount.self, subscriber: subscriber)
			for value: UInt64 in 0..<20 {
				try await store.transaction(owner: "owner") { txn throws(StoreError) in
					try txn.insert(NotifiedCount.self, value: value)
					try txn.commit()
				}
			}
			#expect(await store.subscriberCount == 1)
			await clock.advance(by: .milliseconds(5))
			await store.flushNotifications()
			#expect(await store.subscriberCount == 1)
			await clock.advance(by: .milliseconds(5))
			await store.flushNotifications()
			#expect(await store.subscriberCount == 0)
			var iterator = stream.makeAsyncIterator()
			#expect(await iterator.next()?.singleton(NotifiedCount.self) == .upsert(0))
			#expect(await iterator.next()?.singleton(NotifiedCount.self) == .upsert(1))
			#expect(await iterator.next() == nil)
			await #expect(throws: StoreError.unknownSubscriber) {
				try await store.subscribe(NotifiedCount.self, subscriber: subscriber)
			}
		}
	}
}
