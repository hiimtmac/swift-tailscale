// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from ts_kv_store at dc90642ca6037ac0d14fff19b1ef70ff772f1005.
import Testing

@testable import Store

@Suite("ts_kv_store::transactions::test")
struct ReconciledTransactionTests {
	@Test("caught_panic_in_operation_fails_commit")
	func caughtOperationFailure() throws {
		var store = StoreDatabase()
		try store.insert(Count.self, owner: "owner", value: 1)
		try store.insert(Items.self, owner: "owner", key: "a", value: "x")
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(Items.self, key: "b", value: "y")
			#expect(throws: StoreError.transactionFailed) {
				try txn.update(Count.self) { value throws(StoreError) in
					value = 2
					throw .transactionFailed
				}
			}
			#expect(throws: StoreError.transactionFailed) { try txn.commit() }
		}
		#expect(store.read.get(Count.self) == 1)
		#expect(store.read.get(Items.self, key: "b") == nil)
		try store.insert(Count.self, owner: "owner", value: 3)
		#expect(store.read.get(Count.self) == 3)
	}

	@Test("caught_panic_outside_operation_does_not_fail_commit")
	func caughtUnrelatedFailure() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(Count.self, value: 1)
			#expect(throws: StoreError.transactionFailed) { throw StoreError.transactionFailed }
			try txn.commit()
		}
		#expect(store.read.get(Count.self) == 1)
	}

	@Test("operation_during_unwinding_does_not_fail_commit")
	func operationDuringCleanup() throws {
		var store = StoreDatabase()

		func fail() throws(StoreError) {
			defer {
				do {
					try store.insert(Count.self, owner: "owner", value: 1)
				} catch {
					Issue.record(error)
				}
			}
			throw .transactionFailed
		}
		#expect(throws: StoreError.transactionFailed) { try fail() }
		#expect(store.read.get(Count.self) == 1)
	}

	@Test("panic_in_with_iter_mut_is_rolled_back")
	func iterationRollback() throws {
		var store = StoreDatabase()
		try store.insert(Items.self, owner: "owner", key: "a", value: "x")
		#expect(throws: StoreError.transactionFailed) {
			try store.transaction(owner: "owner") { txn throws(StoreError) in
				try txn.updateEach(Items.self) { _, value throws(StoreError) in
					value += "!"
					throw .transactionFailed
				}
			}
		}
		try store.insert(Counters.self, owner: "owner", key: 1, value: 1)
		#expect(store.read.get(Items.self, key: "a") == "x")
	}

	@Test("two_tables_of_one_txn_are_mutable_at_once")
	func twoTables() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			// Swift scopes mutation to one transaction, rather than exposing Rust's
			// simultaneous disjoint references into generated schema storage.
			try txn.insert(Items.self, key: "k", value: "v")
			try txn.insert(Counters.self, key: 1, value: 7)
			#expect(txn.read.get(Items.self, key: "k") == "v")
			#expect(txn.read.get(Counters.self, key: 1) == 7)
			try txn.commit()
		}
		#expect(store.read.get(Items.self, key: "k") == "v")
		#expect(store.read.get(Counters.self, key: 1) == 7)
	}

	@Test("a_table_and_a_singleton_of_one_txn_are_mutable_at_once")
	func tableAndSingleton() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(Items.self, key: "k", value: "v")
			try txn.insert(Count.self, value: 7)
			#expect(txn.read.get(Items.self, key: "k") == "v")
			#expect(txn.read.get(Count.self) == 7)
			try txn.commit()
		}
		#expect(store.read.get(Items.self, key: "k") == "v")
		#expect(store.read.get(Count.self) == 7)
	}

	@Test("two_ro_tables_of_one_txn_are_readable_at_once")
	func twoReadTables() throws {
		var store = StoreDatabase()
		try store.insert(Items.self, owner: "owner", key: "k", value: "v")
		try store.insert(Counters.self, owner: "owner", key: 1, value: 7)
		let snapshot = store.read
		let items = snapshot.rows(Items.self)
		let counters = snapshot.rows(Counters.self)
		#expect(items["k"] == "v")
		#expect(counters[1] == 7)
	}

	@Test("view_iterated_while_other_views_are_mutated")
	func readWhileMutating() throws {
		var store = StoreDatabase()
		try store.insert(Items.self, owner: "owner", key: "a", value: "x")
		try store.insert(Items.self, owner: "owner", key: "b", value: "y")
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.delete(Items.self, key: "b")
			var iterator = txn.read.rows(Items.self).makeIterator()
			try txn.insert(Counters.self, key: 1, value: 1)
			try txn.insert(Count.self, value: 1)
			let entry = iterator.next()
			#expect(entry?.key == "a" && entry?.value == "x")
			#expect(iterator.next() == nil)
			try txn.commit()
		}
		#expect(store.read.get(Counters.self, key: 1) == 1)
		#expect(store.read.get(Count.self) == 1)
	}

	@Test("view_mutably_iterated_while_other_views_are_mutated")
	func mutateAcrossCollections() throws {
		var store = StoreDatabase()
		try store.insert(Items.self, owner: "owner", key: "a", value: "x")
		try store.insert(Items.self, owner: "owner", key: "b", value: "y")
		try store.insert(Count.self, owner: "owner", value: 0)
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.delete(Items.self, key: "b")
			// Owned iteration permits other collections to change without overlapping
			// inout access. All writes still publish atomically at commit.
			for (key, value) in txn.read.rows(Items.self) {
				try txn.insert(Counters.self, key: 1, value: UInt64(value.count))
				try txn.update(Count.self) { $0 += 1 }
				try txn.update(Items.self, key: key) { $0 += "!" }
			}
			try txn.commit()
		}
		#expect(store.read.get(Items.self, key: "a") == "x!")
		#expect(store.read.get(Counters.self, key: 1) == 1)
		#expect(store.read.get(Count.self) == 1)
	}

	@Test("txn_writes_visible_after_commit")
	func singletonCommitAlias() throws {
		try TransactionTests().commit()
	}

	@Test("txn_table_writes_visible_after_commit")
	func tableCommitAlias() throws {
		try TransactionTests().tableCommit()
	}

	@Test("txn_len_unchanged_after_removing_absent_keys")
	func absentRemovals() throws {
		var store = StoreDatabase()
		try store.insert(Items.self, owner: "owner", key: "a", value: "1")
		try store.insert(Items.self, owner: "owner", key: "b", value: "2")
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			for key in ["x", "y", "z"] { try txn.delete(Items.self, key: key) }
			#expect(txn.read.count(Items.self) == 2)
			#expect(!txn.read.rows(Items.self).isEmpty)
		}
	}

	@Test("txn_remove_then_reinsert_same_key")
	func removeReinsert() throws {
		var store = StoreDatabase()
		try store.insert(Items.self, owner: "owner", key: "a", value: "old")
		try store.insert(Items.self, owner: "owner", key: "b", value: "b")
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.delete(Items.self, key: "a")
			try txn.delete(Items.self, key: "b")
			try txn.insert(Items.self, key: "a", value: "new")
			#expect(txn.read.rows(Items.self) == ["a": "new"])
			try txn.commit()
		}
		#expect(store.read.rows(Items.self) == ["a": "new"])
	}

	@Test("txn_clear_insert_then_remove_same_key")
	func clearInsertRemove() throws {
		var store = StoreDatabase()
		try store.insert(Items.self, owner: "owner", key: "a", value: "1")
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.clear(Items.self)
			try txn.insert(Items.self, key: "b", value: "2")
			try txn.insert(Items.self, key: "c", value: "3")
			try txn.delete(Items.self, key: "b")
			#expect(txn.read.rows(Items.self) == ["c": "3"])
			try txn.commit()
		}
		#expect(store.read.rows(Items.self) == ["c": "3"])
	}

	@Test("txn_remove_cleared_key_after_clear")
	func removeCleared() throws {
		var store = StoreDatabase()
		try store.insert(Items.self, owner: "owner", key: "a", value: "1")
		try store.insert(Items.self, owner: "owner", key: "b", value: "2")
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.clear(Items.self)
			try txn.insert(Items.self, key: "b", value: "new")
			try txn.delete(Items.self, key: "a")
			#expect(txn.read.rows(Items.self) == ["b": "new"])
			try txn.commit()
		}
		#expect(store.read.rows(Items.self) == ["b": "new"])
	}

	@Test("txn_clear_twice")
	func clearTwice() throws {
		var store = StoreDatabase()
		try store.insert(Items.self, owner: "owner", key: "a", value: "1")
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.clear(Items.self)
			try txn.insert(Items.self, key: "b", value: "2")
			try txn.clear(Items.self)
			try txn.insert(Items.self, key: "c", value: "3")
			#expect(txn.read.rows(Items.self) == ["c": "3"])
			try txn.commit()
		}
		#expect(store.read.rows(Items.self) == ["c": "3"])
	}
}
