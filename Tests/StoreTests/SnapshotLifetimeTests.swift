// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Testing

@testable import Store

enum RetainedRows: TableDescriptor {
	typealias Key = Int
	typealias Value = SharedText
	static let owner = "owner"
}
enum AliasedRows: TableDescriptor {
	typealias Key = Int
	typealias Value = [String]
	static let owner = "owner"
}
enum Aliases: IndexDescriptor {
	typealias Base = AliasedRows
	static let name = "aliases"

	static func keys(for value: [String]) -> [String] {
		value
	}
}

@Suite("Store snapshot and transaction lifetime regressions")
struct SnapshotLifetimeTests {
	@Test("Unwatched transactions omit change records; later subscriptions see current state")
	func unwatchedChanges() throws {
		var store = StoreDatabase(notificationsEnabled: true)
		// A registered subscriber without subscriptions does not need change tracking.
		let subscriber = store.registerSubscriber(owner: "owner")
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(NotifiedCount.self, value: 1)
			try txn.update(NotifiedCount.self) { $0 = 2 }
			try txn.delete(NotifiedCount.self)
			try txn.insert(NotifiedCount.self, value: 3)
			try txn.insert(AliasedRows.self, key: 1, value: ["a"])
			try txn.updateEach(AliasedRows.self) { _, value in
				value = ["b"]
				return true
			}
			try txn.delete(AliasedRows.self, key: 1)
			try txn.clear(AliasedRows.self)
			try txn.insert(AliasedRows.self, key: 2, value: ["c"])
			#expect(txn.changes.isEmpty)
			try txn.commit()
		}
		#expect(store.pendingNotifications.isEmpty)
		#expect(try store.read.get(Aliases.self, key: "c")?.key == 2)
		let subscription = try store.subscribe(
			NotifiedCount.self,
			subscriber: subscriber,
			notifyCurrent: true
		)
		#expect(
			store.pendingNotifications.first?[subscription]?.first?.singleton(NotifiedCount.self)
				== .upsert(3)
		)
		_ = store.takeNotifications()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.update(NotifiedCount.self) { $0 = 4 }
			#expect(txn.changes.count == 1)
			try txn.commit()
		}
		#expect(
			store.pendingNotifications.first?[subscription]?.first?.singleton(NotifiedCount.self)
				== .upsert(4)
		)
	}

	@Test("Early iterator exit releases retained rows; writers never wait for iterators")
	func iteratorRetention() throws {
		weak var retained: SharedText?
		do {
			var store = StoreDatabase()
			do {
				let value = SharedText("retained")
				retained = value
				try store.insert(RetainedRows.self, owner: "owner", key: 1, value: value)
				try store.insert(RetainedRows.self, owner: "owner", key: 2, value: SharedText("other"))
			}
			var iterator = store.read.rows(RetainedRows.self).makeIterator()
			try store.clear(RetainedRows.self, owner: "owner")
			#expect(store.read.count(RetainedRows.self) == 0)
			#expect(retained != nil)
			#expect(iterator.next() != nil)
			// Intentionally leave one row unvisited. No iterator lock or cleanup hook exists.
			withExtendedLifetime(iterator) {}
		}
		#expect(retained == nil)
	}

	@Test("Throwing after a commit request discards the draft and releases new values")
	func failedCommitScope() throws {
		var store = StoreDatabase()
		weak var retained: SharedText?
		do {
			let value = SharedText("draft")
			retained = value
			#expect(throws: StoreError.transactionFailed) {
				try store.transaction(owner: "owner") { txn throws(StoreError) in
					try txn.insert(RetainedRows.self, key: 1, value: value)
					try txn.commit()
					throw .transactionFailed
				}
			}
		}
		#expect(store.read.count(RetainedRows.self) == 0)
		#expect(retained == nil)
	}

	@Test("Multiple and empty computed index keys track mutation, removal and collision recovery")
	func multipleKeys() throws {
		var store = StoreDatabase()
		try store.insert(AliasedRows.self, owner: "owner", key: 1, value: ["a", "b"])
		let snapshot = store.read
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.update(AliasedRows.self, key: 1) { $0 = ["c", "d"] }
			#expect(try txn.read.get(Aliases.self, key: "a") == nil)
			#expect(try txn.read.get(Aliases.self, key: "d")?.key == 1)
			try txn.insert(AliasedRows.self, key: 2, value: [])
			try txn.insert(AliasedRows.self, key: 3, value: ["c"])
			#expect(throws: StoreError.nonUniqueIndexKey("aliases")) {
				try txn.read.checkConsistent(Aliases.self)
			}
			try txn.clear(AliasedRows.self)
			try txn.insert(AliasedRows.self, key: 4, value: ["e", "f"])
			try txn.commit()
		}
		#expect(try snapshot.get(Aliases.self, key: "a")?.key == 1)
		#expect(try store.read.get(Aliases.self, key: "e")?.key == 4)
		try store.delete(AliasedRows.self, owner: "owner", key: 4)
		#expect(try store.read.indexRows(Aliases.self).isEmpty)
	}
}
