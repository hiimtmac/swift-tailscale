// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Store
import Testing

@Suite("Caller-owned schema preserves transaction behavior")
struct SchemaBoundaryTests {
	@Test func snapshotAndRollback() throws {
		var database = Store::StoreDatabase<BoundarySchema>()
		try database.transaction(owner: "benchmark") { transaction throws(StoreError) in
			try transaction.insert(
				BoundaryStoreRows.self,
				key: 1,
				value: .init(
					secondary: 10,
					value: 7
				)
			)
			try transaction.commit()
		}
		let old = database.read
		try database.transaction(owner: "benchmark") { transaction throws(StoreError) in
			try transaction.update(BoundaryStoreRows.self, key: 1) {
				$0.secondary = 20; $0.value = 9
			}
			try transaction.commit()
		}
		#expect(try old.get(BoundaryStoreSecondary.self, key: 10)?.value.value == 7)
		#expect(try database.read.get(BoundaryStoreSecondary.self, key: 20)?.value.value == 9)
		try database.transaction(owner: "benchmark") { transaction throws(StoreError) in
			try transaction.delete(BoundaryStoreRows.self, key: 1)
			try transaction.rollback()
		}
		#expect(database.read.count(BoundaryStoreRows.self) == 1)
	}

	@Test func throwAfterCommit() throws {
		var database = Store::StoreDatabase<BoundarySchema>()
		#expect(throws: StoreError.transactionFailed) {
			try database.transaction(owner: "benchmark") { transaction throws(StoreError) in
				try transaction.insert(
					BoundaryStoreRows.self,
					key: 1,
					value: .init(
						secondary: 10,
						value: 7
					)
				)
				try transaction.commit()
				throw .transactionFailed
			}
		}
		#expect(database.read.count(BoundaryStoreRows.self) == 0)
	}

	@Test func caughtMutationFailure() throws {
		var database = Store::StoreDatabase<BoundarySchema>()
		#expect(throws: StoreError.transactionFailed) {
			try database.transaction(owner: "benchmark") { transaction throws(StoreError) in
				try transaction.insert(
					BoundaryStoreRows.self,
					key: 1,
					value: .init(
						secondary: 10,
						value: 7
					)
				)
				do {
					try transaction.update(BoundaryStoreRows.self, key: 1) { _ throws(StoreError) in
						throw .transactionFailed
					}
				} catch {
					// A caught callback failure must still make commit fail.
				}
				try transaction.commit()
			}
		}
		#expect(database.read.count(BoundaryStoreRows.self) == 0)
	}

	@Test func poisonedIndex() throws {
		var database = Store::StoreDatabase<BoundarySchema>()
		#expect(throws: StoreError.nonUniqueIndexKey("secondary")) {
			try database.transaction(owner: "benchmark") { transaction throws(StoreError) in
				try transaction.insert(
					BoundaryStoreRows.self,
					key: 1,
					value: .init(
						secondary: 10,
						value: 7
					)
				)
				try transaction.insert(
					BoundaryStoreRows.self,
					key: 2,
					value: .init(
						secondary: 10,
						value: 8
					)
				)
				try transaction.commit()
			}
		}
		#expect(database.read.count(BoundaryStoreRows.self) == 0)
	}
}
