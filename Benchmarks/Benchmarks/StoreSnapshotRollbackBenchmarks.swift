// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Benchmark
import Store

/// Reused, populated storage exposes small-write and bulk rollback costs.
enum StoreSnapshotRollbackBenchmarks {
	private struct Schema: StoreSchema {
		var rows = TableStorage<Rows>()

		init() {}

		func checkConsistent() throws(StoreError) {
			try rows.checkConsistent()
		}
	}

	private enum Rows: TableDescriptor {
		typealias Indexes = IndexStorage<Secondary>
		static var path: WritableKeyPath<Schema, TableStorage<Self>> { \.rows }

		typealias Key = Int
		typealias Value = Int
		static let owner = "benchmark"
	}

	private enum Secondary: SingleKeyIndexDescriptor {
		static var path: WritableKeyPath<Base.Indexes, IndexStorage<Self>> { \.self }

		typealias Base = Rows
		typealias Key = Int
		static let name = "secondary"

		static func key(for value: Int) -> Int {
			value
		}
	}

	/// The 128-row store each workload starts from. It is built when the workload
	/// is registered, outside the measured region as a setup hook would be, because
	/// package-benchmark's setup hooks are `@Sendable` and the measured closure
	/// mutates this non-Sendable value.
	private static func populatedStore() -> StoreDatabase<Schema> {
		var store = StoreDatabase<Schema>()
		do {
			try store.transaction(owner: "benchmark", rollback: .snapshot) { txn throws(StoreError) in
				for key in 0..<128 { try txn.insert(Rows.self, key: key, value: key) }
				try txn.commit()
			}
		} catch {
			preconditionFailure("Populating the benchmark store failed: \(error)")
		}
		return store
	}

	static func register() {
		let configuration = Benchmark.Configuration(
			metrics: [.wallClock, .mallocCountTotal, .mallocBytesCount],
			maxDuration: .seconds(3),
			maxIterations: 1_000_000,
			thresholds: [
				.wallClock: .init(relative: [.p50: 5]),
				.mallocCountTotal: .init(absolute: [.p50: 0]),
			]
		)
		for edits in [0, 1, 4, 16, 128] {
			for commit in [false, true] {
				var store = Self.populatedStore()
				Benchmark(
					"storepolicy.snapshot.\(commit ? "commit" : "rollback")\(edits)",
					configuration: configuration,
					closure: { _ in
						let first = store.read.get(Rows.self, key: 0)!
						try store.transaction(owner: "benchmark", rollback: .snapshot) { txn throws(StoreError) in
							for key in 0..<edits {
								try txn.update(Rows.self, key: key) { $0 += 128 }
							}
							if commit { try txn.commit() }
						}
						let expected = first + (commit && edits > 0 ? 128 : 0)
						precondition(store.read.count(Rows.self) == 128)
						let indexed = try store.read.get(Secondary.self, key: expected)!
						precondition(indexed.key == 0)
						blackHole(expected)
					}
				)
			}
		}
	}
}
