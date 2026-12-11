// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Benchmark
import HashTreeCollections
import Store

private struct TreeSchema: StoreSchema {
	var reuserows = TableStorage<ReuseRows>()

	init() {}

	func checkConsistent() throws(StoreError) {
		try reuserows.checkConsistent()
	}
}

private struct ReuseRow: Sendable, Equatable {
	var value: Int
}

private enum ReuseRows: TableDescriptor {
	typealias Rows = TreeDictionary<Int, ReuseRow>
	typealias Indexes = NoIndexes<Self>
	static var path: WritableKeyPath<TreeSchema, TableStorage<Self>> { \.reuserows }

	typealias Key = Int
	typealias Value = ReuseRow
	static let owner = "reuse-benchmark"
}

@inline(never)

private func sparseEdits(
	_ store: KVStore<TreeSchema, ContinuousClock>,
	size: Int
) async throws(StoreError) -> Int {
	var snapshots: [StoreSnapshot<TreeSchema>] = []
	snapshots.reserveCapacity(16)
	for edit in 0..<16 {
		let previous = await store.snapshot()
		snapshots.append(previous)
		let key = (edit * 73) % size
		let old = previous.get(ReuseRows.self, key: key)!.value
		try await store.transaction(owner: ReuseRows.owner) { txn throws(StoreError) in
			try txn.update(ReuseRows.self, key: key) { $0.value += 1 }
			try txn.commit()
		}
		precondition(previous.get(ReuseRows.self, key: key)!.value == old)
	}
	return snapshots.reduce(0) { $0 + $1.count(ReuseRows.self) }
}

extension Runner {
	static func registerStoreTreeSnapshotBenchmarks() {
		let configuration = Benchmark.Configuration(
			metrics: [.wallClock, .mallocCountTotal, .mallocBytesCount],
			maxDuration: .seconds(3),
			maxIterations: 1_000_000,
			thresholds: [
				.wallClock: .init(relative: [.p50: 5]),
				.mallocCountTotal: .init(absolute: [.p50: 0]),
			]
		)
		for size in [1023, 1024, 4096] {
			Benchmark("storepolicy.tree.construct\(size)", configuration: configuration) { _ in
				let store = KVStore<TreeSchema, ContinuousClock>(clock: ContinuousClock())
				try await store.transaction(owner: ReuseRows.owner) { txn throws(StoreError) in
					for key in 0..<size {
						try txn.insert(ReuseRows.self, key: key, value: ReuseRow(value: key))
					}
					try txn.commit()
				}
				let snapshot = await store.snapshot()
				precondition(snapshot.count(ReuseRows.self) == size)
				blackHole(snapshot.get(ReuseRows.self, key: size - 1)!.value)
			}
		}
		for size in [128, 512, 1023, 1024, 4096, 16384] {
			let store = KVStore<TreeSchema, ContinuousClock>(clock: ContinuousClock())
			Benchmark(
				"storepolicy.tree.sparseSnapshots\(size)",
				configuration: configuration,
				closure: { _ in
					let result = try await sparseEdits(store, size: size)
					precondition(result == size * 16)
					blackHole(result)
				},
				setup: {
					try await store.transaction(owner: ReuseRows.owner) { txn throws(StoreError) in
						for key in 0..<size {
							try txn.insert(ReuseRows.self, key: key, value: ReuseRow(value: key))
						}
						try txn.commit()
					}
				}
			)
		}
	}
}
