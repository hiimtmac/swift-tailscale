// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Benchmark
import Compatibility
import Store

/// A reduced model, with both rollback strategies sharing the same concrete schema.
/// Keep these results separate from production Store/Rust workload ratios.
enum StorePrototypeBenchmarks {
	@inline(never)
	private static func batch(
		_ strategy: StorePrototype.Strategy,
		commit: Bool,
		updates: Bool
	) throws(StoreError) -> Int {
		var store = StorePrototype()
		let total = try store.transaction(strategy) { txn throws(StoreError) in
			for key in 0..<128 {
				try txn.insert(key: key, value: .init(secondary: (key * 73) % 128, value: key))
			}
			if updates {
				for key in 0..<128 {
					try txn.update(key: key) {
						$0.secondary += 128; $0.value *= 2
					}
				}
			}
			// Read by secondary key just like the production workload.
			var sum = updates ? txn.read.rows.count : 0
			for key in updates ? 128..<256 : 0..<128 {
				sum += txn.read.rows[txn.read.index[key]!]!.value
			}
			if commit { try txn.commit() } else { try txn.rollback() }
			return sum
		}
		return updates ? total : total + store.read.rows.count
	}

	@inline(never)
	private static func individual(_ strategy: StorePrototype.Strategy, retaining: Bool) throws(StoreError) -> Int {
		var store = StorePrototype()
		var snapshots = UniqueArray<StorePrototype.Snapshot>()
		for key in 0..<128 {
			try store.transaction(strategy) { txn throws(StoreError) in
				try txn.insert(key: key, value: .init(secondary: (key * 73) % 128, value: key))
				try txn.commit()
			}
		}
		for key in 0..<128 {
			if retaining { snapshots.append(store.read) }
			try store.transaction(strategy) { txn throws(StoreError) in
				try txn.update(key: key) {
					$0.secondary += 128; $0.value *= 2
				}
				try txn.commit()
			}
		}
		for key in snapshots.indices {
			precondition(snapshots[key].rows[key]!.value == key)
			precondition(snapshots[key].index[(key * 73) % 128] == key)
		}
		var total = store.read.rows.count
		for key in 128..<256 { total += store.read.rows[store.read.index[key]!]!.value }
		return total
	}

	/// Untimed controls verify the properties this reduced model claims to preserve.
	private static func verify() throws(StoreError) {
		for strategy in StorePrototype.Strategy.allCases {
			var store = StorePrototype()
			try store.transaction(strategy) { txn throws(StoreError) in
				try txn.insert(key: 1, value: .init(secondary: 10, value: 100))
				try txn.commit()
			}
			let original = store.read
			try store.transaction(strategy) { txn throws(StoreError) in
				try txn.remove(key: 1)
				try txn.insert(key: 1, value: .init(secondary: 11, value: 101))
				try txn.clear()
				try txn.insert(key: 2, value: .init(secondary: 20, value: 200))
				try txn.rollback()
			}
			precondition(store.read == original)
			do throws(StoreError) {
				try store.transaction(strategy) { txn throws(StoreError) in
					try txn.clear()
					try txn.commit()
					throw .missingNotifier
				}
				preconditionFailure("throw after commit must escape")
			} catch { precondition(error == .missingNotifier) }
			precondition(store.read == original)
			do throws(StoreError) {
				try store.transaction(strategy) { txn throws(StoreError) in
					do throws(StoreError) {
						try txn.update(key: 1) { row throws(StoreError) in
							row.value = 0; throw .missingNotifier
						}
					} catch { precondition(error == .missingNotifier) }
					try txn.commit()
				}
				preconditionFailure("caught mutation error must prevent commit")
			} catch { precondition(error == .transactionFailed) }
			precondition(store.read == original)
			do throws(StoreError) {
				try store.transaction(strategy) { txn throws(StoreError) in
					try txn.insert(key: 2, value: .init(secondary: 10, value: 200))
					try txn.commit()
				}
				preconditionFailure("collision must prevent commit")
			} catch { precondition(error == .nonUniqueIndexKey("prototype")) }
			precondition(store.read == original)
			try store.transaction(strategy) { txn throws(StoreError) in
				try txn.insert(key: 2, value: .init(secondary: 10, value: 200))
				try txn.clear()
				try txn.insert(key: 3, value: .init(secondary: 30, value: 300))
				try txn.commit()
			}
			precondition(original.rows[1]!.value == 100 && original.index[10] == 1)
			precondition(store.read.rows.count == 1 && store.read.index[30] == 3)
		}
	}

	static func register() {
		do throws(StoreError) { try verify() } catch {
			preconditionFailure("Store prototype control failed: \(error)")
		}
		let configuration = Benchmark.Configuration(
			metrics: [.wallClock, .mallocCountTotal, .mallocBytesCount],
			maxDuration: .seconds(3),
			maxIterations: 1_000_000,
			thresholds: [.wallClock: .init(relative: [.p50: 5]), .mallocCountTotal: .init(absolute: [.p50: 0])]
		)
		for strategy in StorePrototype.Strategy.allCases {
			for commit in [true, false] {
				Benchmark(
					"storeproto.\(strategy.rawValue).\(commit ? "commit" : "rollback")128",
					configuration: configuration
				) { _ in
					let total = try batch(strategy, commit: commit, updates: false)
					precondition(total == (commit ? 8256 : 8128)); blackHole(total)
				}
			}
			Benchmark("storeproto.\(strategy.rawValue).batchedUpdates128", configuration: configuration) { _ in
				let total = try batch(strategy, commit: true, updates: true)
				precondition(total == 16384); blackHole(total)
			}
			for retaining in [false, true] {
				Benchmark(
					"storeproto.\(strategy.rawValue).\(retaining ? "retained" : "individual")128",
					configuration: configuration
				) { _ in
					let total = try individual(strategy, retaining: retaining)
					precondition(total == 16384); blackHole(total)
				}
			}
		}
	}
}
