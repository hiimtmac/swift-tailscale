// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from ts_kv_store at dc90642ca6037ac0d14fff19b1ef70ff772f1005.
import Testing

@testable import Store

@Suite("ts_kv_store::raw::test")
struct ReconciledOwnershipTests {
	@Test("with_owner_singleton_round_trip")
	func singletonRoundTrip() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(Count.self, value: 5)
			#expect(txn.read.get(Count.self) == 5)
			#expect(txn.read.with(Count.self) { $0 * 2 } == 10)
			let updated: Void? = try txn.update(Count.self) { $0 += 1 }
			#expect(updated != nil)
			#expect(txn.read.get(Count.self) == 6)
			try txn.delete(Count.self)
			#expect(txn.read.get(Count.self) == nil)
			try txn.commit()
		}
	}

	@Test("with_owner_table_round_trip")
	func tableRoundTrip() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(Items.self, key: "a", value: "alpha")
			try txn.insert(Items.self, key: "b", value: "beta")
			#expect(txn.read.get(Items.self, key: "a") == "alpha")
			#expect(txn.read.with(Items.self, key: "a") { $0.count } == 5)
			#expect(txn.read.count(Items.self) == 2)
			try txn.update(Items.self, key: "a") { $0 += "!" }
			#expect(txn.read.get(Items.self, key: "a") == "alpha!")
			#expect(txn.read.rows(Items.self).keys.sorted() == ["a", "b"])
			#expect(txn.read.rows(Items.self).values.count == 2)
			try txn.updateEach(Items.self) { _, value in
				value += "?"
				return true
			}
			#expect(txn.read.get(Items.self, key: "b") == "beta?")
			try txn.delete(Items.self, key: "a")
			#expect(txn.read.count(Items.self) == 1)
			try txn.clear(Items.self)
			#expect(txn.read.rows(Items.self).isEmpty)
			try txn.commit()
		}
	}

	@Test("with_owner_transaction_uses_the_owner")
	func transactionOwner() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(Count.self, value: 1)
			try txn.insert(Items.self, key: "k", value: "v")
			try txn.commit()
		}
		#expect(store.read.get(Count.self) == 1)
		#expect(store.read.get(Items.self, key: "k") == "v")
	}

	@Test("with_owner_writes_visible_to_the_store")
	func visibleWrites() throws {
		var store = StoreDatabase()
		try store.insert(Count.self, owner: "owner", value: 7)
		try store.insert(Items.self, owner: "owner", key: "k", value: "v")
		#expect(store.read.get(Count.self) == 7)
		#expect(store.read.get(Items.self, key: "k") == "v")
	}

	@Test("with_owner_wrong_owner_panics")
	func wrongOwner() throws {
		var store = StoreDatabase()
		try store.insert(Count.self, owner: "owner", value: 1)
		#if DEBUG
			#expect(throws: StoreError.ownershipViolation) {
				try store.insert(Count.self, owner: "other", value: 2)
			}
			#expect(store.read.get(Count.self) == 1)
		#else
			try store.insert(Count.self, owner: "other", value: 2)
			#expect(store.read.get(Count.self) == 2)
		#endif
	}

	@Test("ts_kv_store::schema::test::send_and_sync")
	func actorIsSendable() async throws {
		let store = KVStore(clock: ContinuousClock())
		try await withThrowingTaskGroup(of: Void.self) { group in
			group.addTask {
				try await store.transaction(owner: "owner") { txn throws(StoreError) in
					try txn.insert(Items.self, key: "k", value: "v")
					try txn.commit()
				}
			}
			try await group.waitForAll()
		}
		#expect(await store.snapshot().get(Items.self, key: "k") == "v")
	}
}
