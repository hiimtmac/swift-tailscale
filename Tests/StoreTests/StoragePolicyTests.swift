// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import HashTreeCollections
@testable import Store
import Testing

private struct PolicySchema<Map: StoreMap<Int, Int> & Sendable>: StoreSchema {
	var rows = TableStorage<PolicyRows<Map>>()
	var count: Int?

	init() {}

	func checkConsistent() throws(StoreError) {
		try rows.checkConsistent()
	}
}

private enum PolicyRows<Map: StoreMap<Int, Int> & Sendable>: TableDescriptor {
	typealias Key = Int
	typealias Value = Int
	typealias Rows = Map
	typealias Indexes = IndexStorage<PolicyIndex<Map>>
	static var owner: String { "owner" }
	static var includesNotificationValue: Bool { true }
	static var path: WritableKeyPath<PolicySchema<Map>, TableStorage<Self>> { \.rows }
}

private enum PolicyIndex<Map: StoreMap<Int, Int> & Sendable>: SingleKeyIndexDescriptor {
	typealias Base = PolicyRows<Map>
	typealias Key = Int
	typealias Entries = Map
	static var name: String { "value" }
	static var path: WritableKeyPath<Base.Indexes, IndexStorage<Self>> { \.self }

	static func key(for value: Int) -> Int {
		value
	}
}

private enum PolicyCount<Map: StoreMap<Int, Int> & Sendable>: SingletonDescriptor {
	typealias Value = Int
	static var owner: String { "owner" }
	static var path: WritableKeyPath<PolicySchema<Map>, Int?> { \.count }
}

@Suite("Store rollback and persistent storage policies")
struct StoragePolicyTests {
	@Test(arguments: [StoreRollbackPolicy.adaptive, .snapshot])
	func dictionary(_ policy: StoreRollbackPolicy) throws {
		try exercise([Int: Int].self, policy: policy)
	}

	@Test(arguments: [StoreRollbackPolicy.adaptive, .snapshot])
	func persistentTree(_ policy: StoreRollbackPolicy) throws {
		try exercise(TreeDictionary<Int, Int>.self, policy: policy)
	}

	private func exercise<Map: StoreMap<Int, Int> & Sendable>(
		_ map: Map.Type,
		policy: StoreRollbackPolicy
	) throws {
		typealias Rows = PolicyRows<Map>
		typealias Index = PolicyIndex<Map>
		typealias Count = PolicyCount<Map>
		var database = Store::StoreDatabase<PolicySchema<Map>>()
		try database.transaction(owner: "owner", rollback: policy) { txn throws(StoreError) in
			for key in 0..<128 { try txn.insert(Rows.self, key: key, value: key) }
			try txn.insert(Count.self, value: 128)
			try txn.commit()
		}
		let before = database.read
		// Both small journal and promoted bulk rollback must preserve exact index mappings.
		for edits in [1, 4, 32] {
			try database.transaction(owner: "owner", rollback: policy) { txn throws(StoreError) in
				for key in 0..<edits { try txn.update(Rows.self, key: key) { $0 += 128 } }
				try txn.delete(Count.self)
				try txn.rollback()
			}
			#expect(database.read.rows(Rows.self) == before.rows(Rows.self))
			#expect(database.read.get(Count.self) == 128)
			#expect(try database.read.get(Index.self, key: 0)?.key == 0)
			#expect(try database.read.get(Index.self, key: 128) == nil)
		}
		// Keep a draft alive across rollback: undo must not mutate that escaped value.
		let draft = try database.transaction(owner: "owner", rollback: policy) { txn throws(StoreError) in
			try txn.insert(Rows.self, key: 0, value: 999)
			return txn.read
		}
		#expect(draft.get(Rows.self, key: 0) == 999)
		#expect(database.read.get(Rows.self, key: 0) == 0)
		#expect(throws: StoreError.transactionFailed) {
			try database.transaction(owner: "owner", rollback: policy) { txn throws(StoreError) in
				try txn.delete(Rows.self, key: 0)
				try txn.commit()
				throw .transactionFailed
			}
		}
		#expect(database.read.get(Rows.self, key: 0) == 0)
		// Collision cleanup restores poison and mappings; clear can recover a draft.
		#expect(throws: StoreError.nonUniqueIndexKey("value")) {
			try database.transaction(owner: "owner", rollback: policy) { txn throws(StoreError) in
				try txn.insert(Rows.self, key: 128, value: 0)
				try txn.commit()
			}
		}
		#expect(try database.read.get(Index.self, key: 0)?.key == 0)
		try database.transaction(owner: "owner", rollback: policy) { txn throws(StoreError) in
			try txn.updateEach(Rows.self) { key, value in
				value = 127 - key; return true
			}
			try txn.commit()
		}
		#expect(try database.read.get(Index.self, key: 0)?.key == 127)
		try database.transaction(owner: "owner", rollback: policy) { txn throws(StoreError) in
			try txn.clear(Rows.self)
			try txn.insert(Rows.self, key: 500, value: 600)
			try txn.commit()
		}
		#expect(database.read.rows(Rows.self) == [500: 600])
		#expect(before.count(Rows.self) == 128)
		#expect(try before.get(Index.self, key: 0)?.key == 0)
	}

	@Test(arguments: [StoreRollbackPolicy.adaptive, .snapshot])
	func persistentNotifications(_ policy: StoreRollbackPolicy) throws {
		typealias Map = TreeDictionary<Int, Int>
		typealias Rows = PolicyRows<Map>
		var database = Store::StoreDatabase<PolicySchema<Map>>(notificationsEnabled: true)
		let subscriber = database.registerSubscriber(owner: "reader")
		let subscription = try database.subscribe(Rows.self, subscriber: subscriber)
		try database.transaction(owner: "owner", rollback: policy) { txn throws(StoreError) in
			try txn.insert(Rows.self, key: 1, value: 10)
			try txn.commit()
		}
		#expect(database.takeNotifications().count == 1)
		try database.transaction(owner: "owner", rollback: policy) { txn throws(StoreError) in
			try txn.update(Rows.self, key: 1) { $0 = 20 }
			try txn.rollback()
		}
		#expect(database.takeNotifications().isEmpty)
		#expect(database.read.get(Rows.self, key: 1) == 10)
		database.unsubscribe(Rows.self, subscription: subscription)
		database.removeSubscriber(subscriber)
	}
	@Test func persistentConcurrentWriters() async throws {
		typealias Map = TreeDictionary<Int, Int>
		typealias Rows = PolicyRows<Map>
		let store = Store::KVStore<PolicySchema<Map>, ContinuousClock>(clock: ContinuousClock())
		try await store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(Rows.self, key: -1, value: -1)
			try txn.commit()
		}
		let retained = await store.snapshot()
		try await withThrowingTaskGroup(of: Void.self) { group in
			for writer in 0..<8 {
				group.addTask {
					for offset in 0..<32 {
						let key = writer * 32 + offset
						try await store.transaction(owner: "owner") { txn throws(StoreError) in
							try txn.insert(Rows.self, key: key, value: key)
							try txn.commit()
						}
					}
				}
			}
			try await group.waitForAll()
		}
		let final = await store.snapshot()
		#expect(final.count(Rows.self) == 257)
		#expect(retained.rows(Rows.self) == [-1: -1])
		for key in 0..<256 { #expect(try final.get(PolicyIndex<Map>.self, key: key)?.key == key) }
	}
}
