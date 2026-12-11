// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Testing

@testable import Store

@Suite("Store retain and default singleton integration", .timeLimit(.minutes(1)))
struct StoreRefreshIntegrationTests {
	@Test(
		"Returned values stay independent when removal is rolled back",
		arguments: [StoreRollbackPolicy.adaptive, .snapshot]
	)
	func removedValueRollback(policy: StoreRollbackPolicy) throws {
		var store = StoreDatabase()
		try store.insert(Items.self, owner: "owner", key: "a", value: "original")
		var removed = try store.transaction(owner: "owner", rollback: policy) { txn throws(StoreError) in
			let value = try txn.remove(Items.self, key: "a")
			try txn.rollback()
			return value
		}
		removed?.append(" changed")
		#expect(removed == "original changed")
		#expect(store.read.get(Items.self, key: "a") == "original")
	}

	@Test(
		"Caught default mutation failure prevents partial transaction publication",
		arguments: [StoreRollbackPolicy.adaptive, .snapshot]
	)
	func caughtDefaultFailure(policy: StoreRollbackPolicy) throws {
		var store = StoreDatabase()
		try store.insert(DefaultCount.self, owner: "owner", value: 7)
		try store.transaction(owner: "owner", rollback: policy) { txn throws(StoreError) in
			try txn.insert(Items.self, key: "a", value: "draft")
			#expect(throws: StoreError.transactionFailed) {
				try txn.update(DefaultCount.self) { value throws(StoreError) in
					value = 99
					throw .transactionFailed
				}
			}
			#expect(throws: StoreError.transactionFailed) { try txn.commit() }
		}
		#expect(store.read.get(DefaultCount.self) == 7)
		#expect(store.read.get(Items.self, key: "a") == nil)
	}

	@Test("Default subscriptions deliver initial state and reset through the actor")
	func actorDefaultSubscription() async throws {
		let store = KVStore(clock: ManualClock())
		try await store.withSubscriber(owner: "owner") { subscriber, stream async throws(StoreError) in
			let subscription = try await store.subscribe(DefaultCount.self, subscriber: subscriber, notifyCurrent: true)
			var iterator = stream.makeAsyncIterator()
			#expect(await iterator.next()?.singleton(DefaultCount.self) == .upsert(0))
			let before = await store.snapshot()
			try await store.transaction(owner: "owner") { txn throws(StoreError) in
				try txn.insert(DefaultCount.self, value: 7)
				try txn.commit()
			}
			#expect(await iterator.next()?.singleton(DefaultCount.self) == .upsert(7))
			try await store.transaction(owner: "owner") { txn throws(StoreError) in
				#expect(try txn.remove(DefaultCount.self) == 7)
				try txn.commit()
			}
			#expect(await iterator.next()?.singleton(DefaultCount.self) == .upsert(0))
			#expect(before.get(DefaultCount.self) == 0)
			await store.unsubscribe(DefaultCount.self, subscription: subscription)
		}
		#expect(await store.subscriberCount == 0)
	}

	@Test("New mutations retain the debug owner check", arguments: ["retain", "default", "remove"])
	func owner(operation: String) throws {
		var store = StoreDatabase()
		try store.insert(Items.self, owner: "owner", key: "a", value: "original")
		try store.insert(DefaultCount.self, owner: "owner", value: 7)
		func mutate(_ store: inout StoreDatabase) throws(StoreError) {
			switch operation {
			case "retain": try store.retain(Items.self, owner: "other") { _, _ in false }
			case "default": try store.delete(DefaultCount.self, owner: "other")
			default: _ = try store.remove(Items.self, owner: "other", key: "a")
			}
		}
		#if DEBUG
			#expect(throws: StoreError.ownershipViolation) { try mutate(&store) }
			#expect(store.read.get(Items.self, key: "a") == "original")
			#expect(store.read.get(DefaultCount.self) == 7)
		#else
			try mutate(&store)
			if operation == "default" {
				#expect(store.read.get(DefaultCount.self) == 0)
			} else {
				#expect(store.read.get(Items.self, key: "a") == nil)
			}
		#endif
	}
}
