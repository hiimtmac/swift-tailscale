// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Derived from b44db0da ts_kv_store::iter::TableIteratorMut::drop, reconciled with
// dc90642's failed-operation rollback. The old successful caught-panic commit
// is superseded behavior.
// Matching executable checks: store_reference.rs --iterator-checks.
import Testing

@testable import Store

struct IterationRow: Sendable, Equatable {
	var secondary: Int
	var value: Int
}
enum IterationRows: TableDescriptor {
	typealias Key = Int
	typealias Value = IterationRow
	static let owner = "benchmark"
	static let includesNotificationValue = true
}
enum IterationIndex: IndexDescriptor {
	typealias Base = IterationRows
	static let name = "secondary"

	static func keys(for value: IterationRow) -> [Int] {
		[value.secondary]
	}
}

@Suite("Store mutable iterator cleanup")
struct IteratorCleanupTests {
	@Test("Catching an owner violation cannot publish earlier writes")
	func caughtOwnerViolation() throws {
		#if DEBUG
			var store = StoreDatabase()
			try store.transaction(owner: "owner") { txn throws(StoreError) in
				try txn.insert(Count.self, value: 7)
				#expect(throws: StoreError.ownershipViolation) {
					try txn.insert(IterationRows.self, key: 1, value: IterationRow(secondary: 1, value: 1))
				}
				#expect(throws: StoreError.transactionFailed) { try txn.commit() }
			}
			#expect(store.read.get(Count.self) == nil)
		#endif
	}

	private func seeded() throws(StoreError) -> StoreDatabase {
		var store = StoreDatabase(notificationsEnabled: true)
		for key in 1...2 {
			try store.insert(
				IterationRows.self,
				owner: "benchmark",
				key: key,
				value: IterationRow(secondary: key, value: key)
			)
		}
		return store
	}

	@Test(
		"All visited rows are deindexed before rebuilding, allowing key swaps",
		arguments: [false, true]
	)
	func swappedKeys(raw: Bool) throws {
		var store = try seeded()
		let subscriber = store.registerSubscriber(owner: "benchmark")
		let subscription = try store.subscribe(IterationRows.self, subscriber: subscriber)
		if raw {
			try store.updateEach(IterationRows.self, owner: "benchmark") { _, value in
				value.secondary = 3 - value.secondary
				return true
			}
		} else {
			try store.transaction(owner: "benchmark") { txn throws(StoreError) in
				try txn.updateEach(IterationRows.self) { _, value in
					value.secondary = 3 - value.secondary
					return true
				}
				#expect(try txn.read.get(IterationIndex.self, key: 1)?.key == 2)
				#expect(try txn.read.get(IterationIndex.self, key: 2)?.key == 1)
				try txn.commit()
			}
		}
		#expect(try store.read.get(IterationIndex.self, key: 1)?.key == 2)
		#expect(try store.read.get(IterationIndex.self, key: 2)?.key == 1)
		let event = store.pendingNotifications.first?[subscription]?.first?.table(IterationRows.self)
		if case .tableUpsert(let keys) = event {
			#expect(keys.sorted() == [1, 2])
		} else {
			Issue.record("Expected a coalesced table upsert, got \(String(describing: event))")
		}
	}

	@Test("Throwing mutation preserves draft consistency but prevents publication")
	func throwingMutation() throws {
		var store = try seeded()
		let subscriber = store.registerSubscriber(owner: "benchmark")
		let subscription = try store.subscribe(IterationRows.self, subscriber: subscriber)
		var visited: Int?
		try store.transaction(owner: "benchmark") { txn throws(StoreError) in
			#expect(throws: StoreError.transactionFailed) {
				try txn.updateEach(IterationRows.self) { key, value throws(StoreError) in
					visited = key
					value.secondary = 9
					throw .transactionFailed
				}
			}
			#expect(try txn.read.get(IterationIndex.self, key: 9)?.key == visited)
			#expect(try txn.read.get(IterationIndex.self, key: visited!) == nil)
			#expect(throws: StoreError.transactionFailed) { try txn.commit() }
		}
		#expect(try store.read.get(IterationIndex.self, key: 9) == nil)
		#expect(try store.read.get(IterationIndex.self, key: visited!)?.key == visited)
		#expect(store.notifications(subscription).isEmpty)
	}
}
