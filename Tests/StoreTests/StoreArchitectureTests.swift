// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Testing

@testable import Store

/// Architectural regressions supplement the ported Rust transaction/index tests.
@Suite("Store architecture rollback")
struct StoreArchitectureTests {
	enum Rows: TableDescriptor {
		typealias Key = Int
		typealias Value = Int
		static let owner = "owner"
	}

	enum Secondary: SingleKeyIndexDescriptor {
		typealias Base = Rows
		typealias Key = Int
		static let name = "secondary"

		static func key(for value: Int) -> Int {
			value
		}
	}

	enum MultiRows: TableDescriptor {
		typealias Key = Int
		typealias Value = [Int]
		static let owner = "owner"
	}

	enum MultiIndex: IndexDescriptor {
		typealias Base = MultiRows
		static let name = "multi"
		static let assertsUnique = true

		static func keys(for value: [Int]) -> [Int] {
			value
		}
	}

	@Test
	func multiKeyAssertionRestoresPartialOperation() throws {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(MultiRows.self, key: 1, value: [1])
			try txn.insert(MultiRows.self, key: 2, value: [2])
			try txn.commit()
		}
		var draft: StoreSnapshot?
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			#expect(throws: StoreError.nonUniqueIndexKey("multi")) {
				try txn.insert(MultiRows.self, key: 1, value: [99, 100, 101, 2])
			}
			draft = txn.read
			#expect(throws: StoreError.transactionFailed) { try txn.commit() }
		}
		#expect(store.read.rows(MultiRows.self) == [1: [1], 2: [2]])
		#expect(try store.read.get(MultiIndex.self, key: 1)?.key == 1)
		#expect(try store.read.get(MultiIndex.self, key: 2)?.key == 2)
		#expect(try store.read.get(MultiIndex.self, key: 99) == nil)
		#expect(draft?.get(MultiRows.self, key: 1) == [99, 100, 101, 2])
		#expect(throws: StoreError.nonUniqueIndexKey("multi")) {
			try draft?.checkConsistent(MultiIndex.self)
		}
	}

	private func populated() throws(StoreError) -> StoreDatabase {
		var store = StoreDatabase()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			for key in 0..<128 { try txn.insert(Rows.self, key: key, value: key) }
			try txn.insert(Count.self, value: 7)
			try txn.commit()
		}
		return store
	}

	@Test(arguments: [1, 2, 8, 128], [0, 1, 2, 3])
	func publicationAndEscapedDraft(
		edits: Int,
		disposition: Int
	) throws {
		var store = try populated()
		var draft: StoreSnapshot?
		do {
			try store.transaction(owner: "owner") { txn throws(StoreError) in
				for key in 0..<edits { try txn.update(Rows.self, key: key) { $0 += 128 } }
				draft = txn.read
				if disposition == 1 { try txn.rollback() }
				if disposition >= 2 { try txn.commit() }
				if disposition == 2 { throw .transactionFailed }
			}
			#expect(disposition != 2)
		} catch {
			#expect(disposition == 2 && error == .transactionFailed)
		}
		for key in 0..<128 {
			let published = key + (disposition == 3 && key < edits ? 128 : 0)
			#expect(store.read.get(Rows.self, key: key) == published)
			#expect(try store.read.get(Secondary.self, key: published)?.key == key)
			let changed = key + (key < edits ? 128 : 0)
			#expect(draft?.get(Rows.self, key: key) == changed)
			#expect(try draft?.get(Secondary.self, key: changed)?.key == key)
		}
	}

	@Test(arguments: [false, true])
	func mixedCollectionsAndClear(commit: Bool) throws {
		var store = try populated()
		let before = store.read
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.delete(Count.self)
			try txn.insert(Items.self, key: "new", value: "value")
			try txn.delete(Rows.self, key: 0)
			try txn.insert(Rows.self, key: 0, value: 256)
			try txn.clear(Rows.self)
			try txn.insert(Rows.self, key: 9, value: 900)
			if commit { try txn.commit() }
		}
		#expect(before.count(Rows.self) == 128)
		#expect(try before.get(Secondary.self, key: 0)?.value == 0)
		#expect(store.read.get(Count.self) == (commit ? nil : 7))
		#expect(store.read.get(Items.self, key: "new") == (commit ? "value" : nil))
		#expect(store.read.count(Rows.self) == (commit ? 1 : 128))
		#expect(try store.read.get(Secondary.self, key: commit ? 900 : 9)?.key == 9)
	}

	@Test
	func poisonRepairAndRollback() throws {
		var store = try populated()
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(Rows.self, key: 1, value: 0)
			#expect(throws: StoreError.nonUniqueIndexKey("secondary")) {
				try txn.read.checkConsistent(Secondary.self)
			}
			try txn.clear(Rows.self)
			try txn.insert(Rows.self, key: 9, value: 900)
		}
		#expect(store.read.count(Rows.self) == 128)
		for key in 0..<128 { #expect(try store.read.get(Secondary.self, key: key)?.key == key) }
	}

	@Test
	func caughtBatchFailureAndEscapedDraft() throws {
		var store = try populated()
		var draft: StoreSnapshot?
		try store.transaction(owner: "owner") { txn throws(StoreError) in
			try txn.insert(Count.self, value: 8)
			#expect(throws: StoreError.transactionFailed) {
				try txn.updateEach(Rows.self) { _, value throws(StoreError) in
					value += 128
					throw .transactionFailed
				}
			}
			draft = txn.read
			#expect(throws: StoreError.transactionFailed) { try txn.commit() }
		}
		#expect(store.read.get(Count.self) == 7)
		#expect(draft?.get(Count.self) == 8)
		#expect(draft?.rows(Rows.self).values.filter { $0 >= 128 }.count == 1)
		for key in 0..<128 { #expect(try store.read.get(Secondary.self, key: key)?.key == key) }
	}
}
