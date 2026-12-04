// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Benchmark
import Store

/// Array-key control exercising Store mutation through notification delivery.
enum StoreSubscribedBenchmarks {
	private struct Schema: StoreSchema {
		var rows = TableStorage<Rows>()

		init() {}

		func checkConsistent() throws(StoreError) {
			try rows.checkConsistent()
		}
	}

	private struct Row: Sendable, Equatable {
		var secondary: Int
		var value: Int
	}

	private enum Rows: TableDescriptor {
		typealias Indexes = IndexStorage<Secondary>
		static var path: WritableKeyPath<Schema, TableStorage<Self>> { \.rows }

		typealias Key = Int
		typealias Value = Row
		static let owner = "benchmark"
	}

	private enum Secondary: IndexDescriptor {
		static var path: WritableKeyPath<Base.Indexes, IndexStorage<Self>> { \.self }

		typealias Base = Rows
		static let name = "secondary"

		static func keys(for value: Row) -> [Int] {
			[value.secondary]
		}
	}

	@inline(never)

	private static func commit() async throws(StoreError) -> Int {
		let store = KVStore<Schema, ContinuousClock>(clock: ContinuousClock())
		return try await store.withSubscriber(owner: "observer") {
			subscriber,
			stream async throws(StoreError) in
			_ = try await store.subscribe(Rows.self, subscriber: subscriber)
			let total = try await store.transaction(owner: Rows.owner) { txn throws(StoreError) in
				for key in 0..<128 {
					try txn.insert(Rows.self, key: key, value: Row(secondary: (key * 73) % 128, value: key))
				}
				var sum = txn.read.count(Rows.self)
				for key in 0..<128 { sum += try txn.read.get(Secondary.self, key: key)!.value.value }
				try txn.commit()
				return sum
			}
			var iterator = stream.makeAsyncIterator()
			guard case .tableUpsert(let keys) = await iterator.next()?.table(Rows.self) else {
				preconditionFailure("Missing Store publication")
			}
			precondition(Set(keys) == Set(0..<128))
			return total
		}
	}

	static func register() {
		Benchmark(
			"storediag.subscribed.commit128",
			configuration: .init(
				metrics: [.wallClock, .mallocCountTotal, .mallocBytesCount],
				maxDuration: .seconds(3),
				maxIterations: 1_000_000,
				thresholds: [.wallClock: .init(relative: [.p50: 5]), .mallocCountTotal: .init(absolute: [.p50: 0])]
			)
		) { _ in
			let total = try await commit()
			precondition(total == 8256)
			blackHole(total)
		}
	}
}
