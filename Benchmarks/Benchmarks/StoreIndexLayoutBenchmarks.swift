// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Benchmark
import Store

/// Eight distinct index identities expose the cost of schema lookup as well as writes.
enum StoreIndexLayoutBenchmarks {
	private struct Schema: StoreSchema {
		var rows = TableStorage<Rows>()

		init() {}

		func checkConsistent() throws(StoreError) {
			try rows.checkConsistent()
		}
	}

	private enum A: Sendable {}
	private enum B: Sendable {}
	private enum C: Sendable {}
	private enum D: Sendable {}
	private enum E: Sendable {}
	private enum F: Sendable {}
	private enum G: Sendable {}
	private enum H: Sendable {}

	private enum Rows: TableDescriptor {
		typealias Indexes = IndexPair<
			IndexStorage<SecondaryA>,
			IndexPair<
				IndexStorage<SecondaryB>,
				IndexPair<
					IndexStorage<SecondaryC>,
					IndexPair<
						IndexStorage<SecondaryD>,
						IndexPair<
							IndexStorage<SecondaryE>,
							IndexPair<
								IndexStorage<SecondaryF>,
								IndexPair<IndexStorage<SecondaryG>, IndexStorage<SecondaryH>>
							>
						>
					>
				>
			>
		>
		static var path: WritableKeyPath<Schema, TableStorage<Self>> { \.rows }

		typealias Key = Int
		typealias Value = Int
		static let owner = "benchmark"
	}

	private enum SecondaryA: SingleKeyIndexDescriptor {
		static var path: WritableKeyPath<Base.Indexes, IndexStorage<Self>> { \.first }

		typealias Base = Rows
		typealias Key = Int
		static var name: String { "secondary" }

		static func key(for value: Int) -> Int {
			value
		}
	}
	private enum SecondaryB: SingleKeyIndexDescriptor {
		static var path: WritableKeyPath<Base.Indexes, IndexStorage<Self>> { \.rest.first }

		typealias Base = Rows
		typealias Key = Int
		static var name: String { "secondary" }

		static func key(for value: Int) -> Int {
			value
		}
	}
	private enum SecondaryC: SingleKeyIndexDescriptor {
		static var path: WritableKeyPath<Base.Indexes, IndexStorage<Self>> { \.rest.rest.first }

		typealias Base = Rows
		typealias Key = Int
		static var name: String { "secondary" }

		static func key(for value: Int) -> Int {
			value
		}
	}
	private enum SecondaryD: SingleKeyIndexDescriptor {
		static var path: WritableKeyPath<Base.Indexes, IndexStorage<Self>> { \.rest.rest.rest.first }

		typealias Base = Rows
		typealias Key = Int
		static var name: String { "secondary" }

		static func key(for value: Int) -> Int {
			value
		}
	}
	private enum SecondaryE: SingleKeyIndexDescriptor {
		static var path: WritableKeyPath<Base.Indexes, IndexStorage<Self>> { \.rest.rest.rest.rest.first }

		typealias Base = Rows
		typealias Key = Int
		static var name: String { "secondary" }

		static func key(for value: Int) -> Int {
			value
		}
	}
	private enum SecondaryF: SingleKeyIndexDescriptor {
		static var path: WritableKeyPath<Base.Indexes, IndexStorage<Self>> { \.rest.rest.rest.rest.rest.first }

		typealias Base = Rows
		typealias Key = Int
		static var name: String { "secondary" }

		static func key(for value: Int) -> Int {
			value
		}
	}
	private enum SecondaryG: SingleKeyIndexDescriptor {
		static var path: WritableKeyPath<Base.Indexes, IndexStorage<Self>> { \.rest.rest.rest.rest.rest.rest.first }

		typealias Base = Rows
		typealias Key = Int
		static var name: String { "secondary" }

		static func key(for value: Int) -> Int {
			value
		}
	}
	private enum SecondaryH: SingleKeyIndexDescriptor {
		static var path: WritableKeyPath<Base.Indexes, IndexStorage<Self>> { \.rest.rest.rest.rest.rest.rest.rest }

		typealias Base = Rows
		typealias Key = Int
		static var name: String { "secondary" }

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
			try store.transaction(owner: "benchmark") { txn throws(StoreError) in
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
		for writes in [false, true] {
			var store = Self.populatedStore()
			Benchmark(
				"storearch.eightIndexes.\(writes ? "update" : "read")128",
				configuration: configuration,
				closure: { _ in
					let first = store.read.get(Rows.self, key: 0)!
					if writes {
						try store.transaction(owner: "benchmark") { txn throws(StoreError) in
							for key in 0..<128 { try txn.update(Rows.self, key: key) { $0 += 128 } }
							try txn.commit()
						}
					}
					let offset = first + (writes ? 128 : 0)
					var total = 0
					for key in 0..<128 {
						total += try store.read.get(SecondaryH.self, key: key + offset)!.key
					}
					precondition(total == 8128)
					blackHole(total)
				}
			)
		}
	}
}
