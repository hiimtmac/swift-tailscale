// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Native lifecycle regressions for ts_kv_store_tokio's selected notification policy.

import Testing

@testable import Store

@Suite("Store notification lifetime", .timeLimit(.minutes(1)))
struct NotificationLifetimeTests {
	@Test("retry runner delivers queued notifications with an injected clock")
	func timedDelivery() async throws {
		let clock = ManualClock()
		let store = KVStore(
			clock: clock,
			channelCapacity: 2,
			retryInterval: .milliseconds(5),
			retryLimit: 3
		)
		try await withThrowingTaskGroup(of: Void.self) { group in
			group.addTask { try await store.runNotifications() }
			try await store.withSubscriber(owner: "owner") {
				subscriber,
				stream async throws(StoreError) in
				_ = try await store.subscribe(NotifiedCount.self, subscriber: subscriber)
				for value: UInt64 in 0..<3 {
					try await store.transaction(owner: "owner") { txn throws(StoreError) in
						try txn.insert(NotifiedCount.self, value: value)
						try txn.commit()
					}
				}
				#expect(await clock.waitForSleepers(1))
				var iterator = stream.makeAsyncIterator()
				#expect(await iterator.next()?.singleton(NotifiedCount.self) == .upsert(0))
				#expect(await iterator.next()?.singleton(NotifiedCount.self) == .upsert(1))
				await clock.advance(by: .milliseconds(5))
				#expect(await iterator.next()?.singleton(NotifiedCount.self) == .upsert(2))
			}
			group.cancelAll()
		}
		#expect(await clock.pendingSleepCount == 0)
		#expect(await store.subscriberCount == 0)
	}

	@Test("shutdown and cancellation interrupt retry sleep", arguments: [false, true])
	func stopDuringRetry(cancel: Bool) async throws {
		let clock = ManualClock()
		let store = KVStore(
			clock: clock,
			channelCapacity: 1,
			retryInterval: .milliseconds(5),
			retryLimit: 3
		)
		try await withThrowingTaskGroup(of: Void.self) { group in
			group.addTask { try await store.runNotifications() }
			group.addTask {
				try await store.withSubscriber(owner: "owner") { subscriber, _ async throws(StoreError) in
					_ = try await store.subscribe(NotifiedCount.self, subscriber: subscriber)
					for value: UInt64 in 0..<2 {
						try await store.transaction(owner: "owner") { txn throws(StoreError) in
							try txn.insert(NotifiedCount.self, value: value)
							try txn.commit()
						}
					}
					#expect(await clock.waitForSleepers(1))
					if !cancel { await store.finishNotifications() }
				}
			}
			_ = try await group.next()
			if cancel { group.cancelAll() }
		}
		#expect(await clock.pendingSleepCount == 0)
		#expect(await store.subscriberCount == 0)
	}

	@Test("successful sends reset the retry allowance")
	func progressResetsFailures() async throws {
		let clock = ManualClock()
		let store = KVStore(
			clock: clock,
			channelCapacity: 2,
			retryInterval: .milliseconds(5),
			retryLimit: 3
		)
		try await store.withSubscriber(owner: "owner") { subscriber, stream async throws(StoreError) in
			_ = try await store.subscribe(NotifiedCount.self, subscriber: subscriber)
			for value: UInt64 in 0..<4 {
				try await store.transaction(owner: "owner") { txn throws(StoreError) in
					try txn.insert(NotifiedCount.self, value: value)
					try txn.commit()
				}
			}
			await clock.advance(by: .milliseconds(5))
			await store.flushNotifications()
			var iterator = stream.makeAsyncIterator()
			#expect(await iterator.next()?.singleton(NotifiedCount.self) == .upsert(0))
			await store.flushNotifications()
			await clock.advance(by: .milliseconds(5))
			await store.flushNotifications()
			#expect(await store.subscriberCount == 1)
			#expect(await iterator.next()?.singleton(NotifiedCount.self) == .upsert(1))
			#expect(await iterator.next()?.singleton(NotifiedCount.self) == .upsert(2))
			await store.flushNotifications()
			#expect(await iterator.next()?.singleton(NotifiedCount.self) == .upsert(3))
		}
	}

	@Test("a stalled subscriber does not block a healthy subscriber")
	func independentSubscribers() async throws {
		let clock = ManualClock()
		let store = KVStore(
			clock: clock,
			channelCapacity: 2,
			retryInterval: .milliseconds(5),
			retryLimit: 3
		)
		try await store.withSubscriber(owner: "owner") { slow, _ async throws(StoreError) in
			_ = try await store.subscribe(NotifiedCount.self, subscriber: slow)
			try await store.withSubscriber(owner: "owner") { fast, stream async throws(StoreError) in
				_ = try await store.subscribe(NotifiedCount.self, subscriber: fast)
				var iterator = stream.makeAsyncIterator()
				for value: UInt64 in 0..<20 {
					try await store.transaction(owner: "owner") { txn throws(StoreError) in
						try txn.insert(NotifiedCount.self, value: value)
						try txn.commit()
					}
					#expect(await iterator.next()?.singleton(NotifiedCount.self) == .upsert(value))
				}
				for _ in 0..<2 {
					await clock.advance(by: .milliseconds(5))
					await store.flushNotifications()
				}
				#expect(await store.subscriberCount == 1)
			}
		}
		#expect(await store.subscriberCount == 0)
	}

	@Test("scope throws remove subscriber and queued payloads")
	func throwingScope() async {
		let store = KVStore(clock: ContinuousClock(), channelCapacity: 1)
		await #expect(throws: StoreError.transactionFailed) {
			try await store.withSubscriber(owner: "owner") { subscriber, _ async throws(StoreError) in
				_ = try await store.subscribe(NotifiedCount.self, subscriber: subscriber)
				for value: UInt64 in 0..<3 {
					try await store.transaction(owner: "owner") { txn throws(StoreError) in
						try txn.insert(NotifiedCount.self, value: value)
						try txn.commit()
					}
				}
				throw .transactionFailed
			}
		}
		#expect(await store.subscriberCount == 0)
	}

	@Test("unsubscribe blocks future commits while already committed notifications drain")
	func unsubscribe() async throws {
		let store = KVStore(clock: ContinuousClock())
		try await store.withSubscriber(owner: "owner") { subscriber, stream async throws(StoreError) in
			let subscription = try await store.subscribe(NotifiedCount.self, subscriber: subscriber)
			try await store.transaction(owner: "owner") { txn throws(StoreError) in
				try txn.insert(NotifiedCount.self, value: 1)
				try txn.commit()
			}
			await store.unsubscribe(NotifiedCount.self, subscription: subscription)
			try await store.transaction(owner: "owner") { txn throws(StoreError) in
				try txn.insert(NotifiedCount.self, value: 2)
				try txn.commit()
			}
			await store.removeSubscriber(subscriber)
			var iterator = stream.makeAsyncIterator()
			#expect(await iterator.next()?.singleton(NotifiedCount.self) == .upsert(1))
			#expect(await iterator.next() == nil)
		}
	}

	@Test("cancelled receiver is removed on the next delivery")
	func closedReceiver() async throws {
		let store = KVStore(clock: ContinuousClock())
		try await store.withSubscriber(owner: "owner") { subscriber, stream async throws(StoreError) in
			_ = try await store.subscribe(NotifiedCount.self, subscriber: subscriber)
			let (ready, signal) = AsyncStream<Void>.makeStream(bufferingPolicy: .bufferingNewest(1))
			await withTaskGroup(of: Void.self) { group in
				group.addTask {
					var iterator = stream.makeAsyncIterator()
					signal.yield(())
					#expect(await iterator.next() == nil)
				}
				var readiness = ready.makeAsyncIterator()
				_ = await readiness.next()
				group.cancelAll()
			}
			try await store.transaction(owner: "owner") { txn throws(StoreError) in
				try txn.insert(NotifiedCount.self, value: 1)
				try txn.commit()
			}
			#expect(await store.subscriberCount == 0)
		}
	}

	@Test("missing notifier is reported without preventing database writes")
	func missingNotifier() async throws {
		var database = StoreDatabase()
		let subscriber = database.registerSubscriber(owner: "owner")
		#expect(throws: StoreError.missingNotifier) {
			try database.subscribe(NotifiedCount.self, subscriber: subscriber)
		}
		let store = KVStore(clock: ContinuousClock())
		await store.finishNotifications()
		await #expect(throws: StoreError.missingNotifier) {
			try await store.withSubscriber(owner: "owner") { _, _ async throws(StoreError) in }
		}
		try await store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(NotifiedCount.self, value: 7)
			try txn.commit()
		}
		#expect(await store.snapshot().get(NotifiedCount.self) == 7)
	}

	struct FailingClock: Clock {
		var now: ManualClock.Instant { .init() }
		var minimumResolution: Duration { .nanoseconds(1) }

		func sleep(
			until deadline: ManualClock.Instant,
			tolerance: Duration?
		) async throws(StoreError) {
			throw .clockFailed
		}
	}

	@Test("clock failure terminates delivery and cleans up subscribers")
	func clockFailure() async throws {
		let store = KVStore(clock: FailingClock(), channelCapacity: 1)
		try await store.withSubscriber(owner: "owner") { subscriber, stream async throws(StoreError) in
			_ = try await store.subscribe(NotifiedCount.self, subscriber: subscriber)
			for value: UInt64 in 0..<2 {
				try await store.transaction(owner: "owner") { txn throws(StoreError) in
					try txn.insert(NotifiedCount.self, value: value)
					try txn.commit()
				}
			}
			await #expect(throws: StoreError.clockFailed) { try await store.runNotifications() }
			#expect(await store.subscriberCount == 0)
			var iterator = stream.makeAsyncIterator()
			#expect(await iterator.next()?.singleton(NotifiedCount.self) == .upsert(0))
			#expect(await iterator.next() == nil)
		}
	}
}
