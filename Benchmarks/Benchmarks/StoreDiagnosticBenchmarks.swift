// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Benchmark
import Store

/// Cost attribution alongside the unchanged Store API workloads. No subscribers.
enum StoreDiagnosticBenchmarks {
	private struct Schema: StoreSchema {
		var rows = TableStorage<Rows>()
		var plainrows = TableStorage<PlainRows>()

		init() {}

		func checkConsistent() throws(StoreError) {
			try rows.checkConsistent()
			try plainrows.checkConsistent()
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

	private enum PlainRows: TableDescriptor {
		typealias Indexes = NoIndexes<Self>
		static var path: WritableKeyPath<Schema, TableStorage<Self>> { \.plainrows }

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

	private static func batch(commit: Bool) throws(StoreError) -> Int {
		var store = StoreDatabase<Schema>(notificationsEnabled: true)
		let total = try store.transaction(owner: "benchmark") { txn throws(StoreError) in
			for key in 0..<128 {
				try txn.insert(Rows.self, key: key, value: Row(secondary: (key * 73) % 128, value: key))
			}
			var sum = 0
			for key in 0..<128 { sum += try txn.read.get(Secondary.self, key: key)!.value.value }
			if commit { try txn.commit() } else { try txn.rollback() }
			return sum
		}
		return total + store.read.count(Rows.self)
	}

	@inline(never)

	private static func noIndex() throws(StoreError) -> Int {
		var store = StoreDatabase<Schema>(notificationsEnabled: true)
		let total = try store.transaction(owner: "benchmark") { txn throws(StoreError) in
			for key in 0..<128 {
				try txn.insert(PlainRows.self, key: key, value: Row(secondary: (key * 73) % 128, value: key))
			}
			var sum = 0
			for key in 0..<128 { sum += txn.read.get(PlainRows.self, key: key)!.value }
			try txn.commit()
			return sum
		}
		return total + store.read.count(PlainRows.self)
	}

	@inline(never)

	private static func updates(batched: Bool) throws(StoreError) -> Int {
		var store = StoreDatabase<Schema>(notificationsEnabled: true)
		if batched {
			try store.transaction(owner: "benchmark") { txn throws(StoreError) in
				for key in 0..<128 {
					try txn.insert(Rows.self, key: key, value: Row(secondary: (key * 73) % 128, value: key))
				}
				for key in 0..<128 {
					try txn.update(Rows.self, key: key) {
						$0.secondary += 128
						$0.value *= 2
					}
				}
				try txn.commit()
			}
		} else {
			for key in 0..<128 {
				try store.transaction(owner: "benchmark") { txn throws(StoreError) in
					try txn.insert(Rows.self, key: key, value: Row(secondary: (key * 73) % 128, value: key))
					try txn.commit()
				}
			}
			for key in 0..<128 {
				try store.transaction(owner: "benchmark") { txn throws(StoreError) in
					try txn.update(Rows.self, key: key) {
						$0.secondary += 128
						$0.value *= 2
					}
					try txn.commit()
				}
			}
		}
		var sum = store.read.count(Rows.self)
		for key in 128..<256 { sum += try store.read.get(Secondary.self, key: key)!.value.value }
		return sum
	}

	@inline(never)

	private static func isolatedEntries(_ store: isolated KVStore<Schema, ContinuousClock>) throws(StoreError) {
		for _ in 0..<256 {
			try store.transaction(owner: "benchmark") { txn throws(StoreError) in try txn.commit() }
		}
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
		for commit in [true, false] {
			Benchmark("storediag.sync.\(commit ? "commit" : "rollback")128", configuration: configuration) { _ in
				let total = try batch(commit: commit)
				precondition(total == (commit ? 8256 : 8128))
				blackHole(total)
			}
		}
		for batched in [true, false] {
			Benchmark(
				"storediag.sync.\(batched ? "batchedUpdates" : "individual")128",
				configuration: configuration
			) {
				_ in
				let total = try updates(batched: batched)
				precondition(total == 16384)
				blackHole(total)
			}
		}
		Benchmark("storediag.sync.noIndex128", configuration: configuration) { _ in
			let total = try noIndex()
			precondition(total == 8256)
			blackHole(total)
		}
		Benchmark("storediag.empty.syncFresh", configuration: configuration) { _ in
			var store = StoreDatabase<Schema>(notificationsEnabled: true)
			try store.transaction(owner: "benchmark") { txn throws(StoreError) in try txn.commit() }
			blackHole(store.read)
		}
		var reused = StoreDatabase<Schema>(notificationsEnabled: true)
		Benchmark("storediag.empty.syncReused", configuration: configuration) { _ in
			try reused.transaction(owner: "benchmark") { txn throws(StoreError) in try txn.commit() }
			blackHole(reused.read)
		}
		Benchmark("storediag.empty.actorFresh", configuration: configuration) { _ in
			let store = KVStore<Schema, ContinuousClock>(clock: ContinuousClock())
			try await store.transaction(owner: "benchmark") { txn throws(StoreError) in try txn.commit() }
			blackHole(store)
		}
		let actor = KVStore<Schema, ContinuousClock>(clock: ContinuousClock())
		Benchmark("storediag.empty.actorReused", configuration: configuration) { _ in
			try await actor.transaction(owner: "benchmark") { txn throws(StoreError) in try txn.commit() }
			blackHole(actor)
		}
		Benchmark("storediag.empty.actorEntries256", configuration: configuration) { _ in
			for _ in 0..<256 {
				try await actor.transaction(owner: "benchmark") { txn throws(StoreError) in try txn.commit() }
			}
			blackHole(actor)
		}
		Benchmark("storediag.empty.actorIsolated256", configuration: configuration) { _ in
			try await isolatedEntries(actor)
			blackHole(actor)
		}
	}
}
