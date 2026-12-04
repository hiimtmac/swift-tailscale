// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Benchmark
import Store

// Caller-owned schema: the Store module cannot name or pre-specialize these types.

private struct BenchSchema: StoreSchema {
	var storerows = TableStorage<BenchStoreRows>()

	var plainstorerows = TableStorage<BenchPlainStoreRows>()

	init() {}

	func checkConsistent() throws(StoreError) {
		try storerows.checkConsistent()
		try plainstorerows.checkConsistent()
	}
}

private struct BenchStoreRow: Sendable, Equatable {
	var secondary: Int

	var value: Int

	init(
		secondary: Int,
		value: Int
	) { self.secondary = secondary; self.value = value }
}

private enum BenchStoreRows: TableDescriptor {
	typealias Indexes = IndexStorage<BenchStoreSecondary>

	static var path: WritableKeyPath<BenchSchema, TableStorage<Self>> { \.storerows }

	typealias Key = Int

	typealias Value = BenchStoreRow

	static let owner = "benchmark"
}

private enum BenchStoreSecondary: SingleKeyIndexDescriptor {
	static var path: WritableKeyPath<Base.Indexes, IndexStorage<Self>> { \.self }

	typealias Key = Int

	typealias Base = BenchStoreRows

	static let name = "secondary"

	static func key(for value: BenchStoreRow) -> Int {
		value.secondary
	}
}

private enum BenchPlainStoreRows: TableDescriptor {
	typealias Indexes = NoIndexes<Self>

	static var path: WritableKeyPath<BenchSchema, TableStorage<Self>> { \.plainstorerows }

	typealias Key = Int

	typealias Value = BenchStoreRow

	static let owner = "benchmark"
}

// Diagnostic: the same insert/update work as individual128 within one actor transaction.
@inline(never)

private func storeBatchedUpdates() async throws(StoreError) -> Int {
	let store = KVStore<BenchSchema, ContinuousClock>(clock: ContinuousClock())
	return try await store.transaction(owner: "benchmark") { txn throws(StoreError) in
		for key in 0..<128 {
			try txn.insert(
				BenchStoreRows.self,
				key: key,
				value: BenchStoreRow(secondary: (key * 73) % 128, value: key)
			)
		}
		for key in 0..<128 {
			try txn.update(BenchStoreRows.self, key: key) {
				$0.secondary += 128
				$0.value *= 2
			}
		}
		var total = txn.read.count(BenchStoreRows.self)
		for key in 128..<256 {
			total += try txn.read.get(BenchStoreSecondary.self, key: key)!.value.value
		}
		try txn.commit()
		return total
	}
}

// Diagnostic: retain the actor/snapshot shape, but omit secondary index maintenance.
@inline(never)

private func storePlainBatch() async throws(StoreError) -> Int {
	let store = KVStore<BenchSchema, ContinuousClock>(clock: ContinuousClock())
	let checksum = try await store.transaction(owner: "benchmark") { txn throws(StoreError) in
		for key in 0..<128 {
			try txn.insert(
				BenchPlainStoreRows.self,
				key: key,
				value: BenchStoreRow(secondary: (key * 73) % 128, value: key)
			)
		}
		var total = 0
		for key in 0..<128 { total += txn.read.get(BenchPlainStoreRows.self, key: key)!.value }
		try txn.commit()
		return total
	}
	return await checksum + (store.snapshot()).count(BenchPlainStoreRows.self)
}

// Includes actor construction/hops and disposal, not just a synchronous storage kernel.
@inline(never)

private func storeBatch(commit: Bool) async throws(StoreError) -> Int {
	let store = KVStore<BenchSchema, ContinuousClock>(clock: ContinuousClock())
	let checksum = try await store.transaction(owner: "benchmark") { txn throws(StoreError) in
		for key in 0..<128 {
			try txn.insert(
				BenchStoreRows.self,
				key: key,
				value: BenchStoreRow(secondary: (key * 73) % 128, value: key)
			)
		}
		var total = 0
		for key in 0..<128 {
			total += try txn.read.get(BenchStoreSecondary.self, key: key)!.value.value
		}
		if commit { try txn.commit() } else { try txn.rollback() }
		return total
	}
	return await checksum + (store.snapshot()).count(BenchStoreRows.self)
}

@inline(never)

private func storeIndividual() async throws(StoreError) -> Int {
	let store = KVStore<BenchSchema, ContinuousClock>(clock: ContinuousClock())
	for key in 0..<128 {
		try await store.transaction(owner: "benchmark") { txn throws(StoreError) in
			try txn.insert(
				BenchStoreRows.self,
				key: key,
				value: BenchStoreRow(secondary: (key * 73) % 128, value: key)
			)
			try txn.commit()
		}
	}
	for key in 0..<128 {
		try await store.transaction(owner: "benchmark") { txn throws(StoreError) in
			try txn.update(BenchStoreRows.self, key: key) {
				$0.secondary += 128
				$0.value *= 2
			}
			try txn.commit()
		}
	}
	let snapshot = await store.snapshot()
	var total = snapshot.count(BenchStoreRows.self)
	for key in 128..<256 {
		total += try snapshot.get(BenchStoreSecondary.self, key: key)!.value.value
	}
	return total
}

extension Runner {
	static func registerStoreBenchmarks() {
		let configuration = Benchmark.Configuration(
			metrics: [.wallClock, .mallocCountTotal, .mallocBytesCount],
			maxDuration: .seconds(3),
			maxIterations: 1_000_000,
			thresholds: [
				.wallClock: .init(relative: [.p50: 5]),
				.mallocCountTotal: .init(absolute: [.p50: 0]),
			]
		)
		for commit in [true, false] {
			Benchmark("store.\(commit ? "commit" : "rollback")128", configuration: configuration) { _ in
				let checksum = try await storeBatch(commit: commit)
				precondition(checksum == (commit ? 8256 : 8128))
				blackHole(checksum)
			}
		}
		Benchmark("store.individual128", configuration: configuration) { _ in
			let checksum = try await storeIndividual()
			precondition(checksum == 16384)
			blackHole(checksum)
		}
		Benchmark("store.batchedUpdates128", configuration: configuration) { _ in
			let checksum = try await storeBatchedUpdates()
			precondition(checksum == 16384)
			blackHole(checksum)
		}
		Benchmark("store.noIndex128", configuration: configuration) { _ in
			let checksum = try await storePlainBatch()
			precondition(checksum == 8256)
			blackHole(checksum)
		}
	}
}
