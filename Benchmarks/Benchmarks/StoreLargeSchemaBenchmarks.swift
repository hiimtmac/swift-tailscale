// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Benchmark
import Store

// Caller-owned schema: the Store module cannot name or pre-specialize these types.

private struct LargeBenchSchema: StoreSchema {
	var storerows = TableStorage<LargeBenchStoreRows>()

	var plainstorerows = TableStorage<LargeBenchPlainStoreRows>()

	var padding0 = TableStorage<Padding0>()
	var padding1 = TableStorage<Padding1>()
	var padding2 = TableStorage<Padding2>()
	var padding3 = TableStorage<Padding3>()
	var padding4 = TableStorage<Padding4>()
	var padding5 = TableStorage<Padding5>()
	var padding6 = TableStorage<Padding6>()
	var padding7 = TableStorage<Padding7>()
	var padding8 = TableStorage<Padding8>()
	var padding9 = TableStorage<Padding9>()
	var padding10 = TableStorage<Padding10>()
	var padding11 = TableStorage<Padding11>()
	var padding12 = TableStorage<Padding12>()
	var padding13 = TableStorage<Padding13>()
	var padding14 = TableStorage<Padding14>()
	var padding15 = TableStorage<Padding15>()
	var padding16 = TableStorage<Padding16>()
	var padding17 = TableStorage<Padding17>()
	var padding18 = TableStorage<Padding18>()
	var padding19 = TableStorage<Padding19>()
	var padding20 = TableStorage<Padding20>()
	var padding21 = TableStorage<Padding21>()
	var padding22 = TableStorage<Padding22>()
	var padding23 = TableStorage<Padding23>()
	var padding24 = TableStorage<Padding24>()
	var padding25 = TableStorage<Padding25>()
	var padding26 = TableStorage<Padding26>()
	var padding27 = TableStorage<Padding27>()
	var padding28 = TableStorage<Padding28>()
	var padding29 = TableStorage<Padding29>()

	init() {}

	func checkConsistent() throws(StoreError) {
		try storerows.checkConsistent()
		try plainstorerows.checkConsistent()
		try padding0.checkConsistent()
		try padding1.checkConsistent()
		try padding2.checkConsistent()
		try padding3.checkConsistent()
		try padding4.checkConsistent()
		try padding5.checkConsistent()
		try padding6.checkConsistent()
		try padding7.checkConsistent()
		try padding8.checkConsistent()
		try padding9.checkConsistent()
		try padding10.checkConsistent()
		try padding11.checkConsistent()
		try padding12.checkConsistent()
		try padding13.checkConsistent()
		try padding14.checkConsistent()
		try padding15.checkConsistent()
		try padding16.checkConsistent()
		try padding17.checkConsistent()
		try padding18.checkConsistent()
		try padding19.checkConsistent()
		try padding20.checkConsistent()
		try padding21.checkConsistent()
		try padding22.checkConsistent()
		try padding23.checkConsistent()
		try padding24.checkConsistent()
		try padding25.checkConsistent()
		try padding26.checkConsistent()
		try padding27.checkConsistent()
		try padding28.checkConsistent()
		try padding29.checkConsistent()
	}
}

private struct LargeBenchStoreRow: Sendable, Equatable {
	var secondary: Int

	var value: Int

	init(
		secondary: Int,
		value: Int
	) { self.secondary = secondary; self.value = value }
}

private enum LargeBenchStoreRows: TableDescriptor {
	typealias Indexes = IndexStorage<LargeBenchStoreSecondary>

	static var path: WritableKeyPath<LargeBenchSchema, TableStorage<Self>> { \.storerows }

	typealias Key = Int

	typealias Value = LargeBenchStoreRow

	static let owner = "benchmark"
}

private enum LargeBenchStoreSecondary: SingleKeyIndexDescriptor {
	static var path: WritableKeyPath<Base.Indexes, IndexStorage<Self>> { \.self }

	typealias Key = Int

	typealias Base = LargeBenchStoreRows

	static let name = "secondary"

	static func key(for value: LargeBenchStoreRow) -> Int {
		value.secondary
	}
}

private enum LargeBenchPlainStoreRows: TableDescriptor {
	typealias Indexes = NoIndexes<Self>

	static var path: WritableKeyPath<LargeBenchSchema, TableStorage<Self>> { \.plainstorerows }

	typealias Key = Int

	typealias Value = LargeBenchStoreRow

	static let owner = "benchmark"
}

@inline(never)

private func storeIndividual() async throws(StoreError) -> Int {
	let store = KVStore<LargeBenchSchema, ContinuousClock>(clock: ContinuousClock())
	for key in 0..<128 {
		try await store.transaction(owner: "benchmark") { txn throws(StoreError) in
			try txn.insert(
				LargeBenchStoreRows.self,
				key: key,
				value: LargeBenchStoreRow(secondary: (key * 73) % 128, value: key)
			)
			try txn.commit()
		}
	}
	for key in 0..<128 {
		try await store.transaction(owner: "benchmark") { txn throws(StoreError) in
			try txn.update(LargeBenchStoreRows.self, key: key) {
				$0.secondary += 128
				$0.value *= 2
			}
			try txn.commit()
		}
	}
	let snapshot = await store.snapshot()
	var total = snapshot.count(LargeBenchStoreRows.self)
	for key in 128..<256 {
		total += try snapshot.get(LargeBenchStoreSecondary.self, key: key)!.value.value
	}
	return total
}

enum StoreLargeSchemaBenchmarks {
	static func register() {
		Benchmark(
			"storepolicy.largeSchema.individual128",
			configuration: .init(
				metrics: [.wallClock, .mallocCountTotal, .mallocBytesCount],
				maxDuration: .seconds(3),
				maxIterations: 1_000_000,
				thresholds: [.wallClock: .init(relative: [.p50: 5]), .mallocCountTotal: .init(absolute: [.p50: 0])]
			)
		) { _ in
			let checksum = try await storeIndividual()
			precondition(checksum == 16384)
			blackHole(checksum)
		}
	}
}

private enum Padding0: TableDescriptor {
	typealias Key = Int
	typealias Value = Int
	static let owner = "benchmark"
	static var path: WritableKeyPath<LargeBenchSchema, TableStorage<Self>> { \.padding0 }
}

private enum Padding1: TableDescriptor {
	typealias Key = Int
	typealias Value = Int
	static let owner = "benchmark"
	static var path: WritableKeyPath<LargeBenchSchema, TableStorage<Self>> { \.padding1 }
}

private enum Padding2: TableDescriptor {
	typealias Key = Int
	typealias Value = Int
	static let owner = "benchmark"
	static var path: WritableKeyPath<LargeBenchSchema, TableStorage<Self>> { \.padding2 }
}

private enum Padding3: TableDescriptor {
	typealias Key = Int
	typealias Value = Int
	static let owner = "benchmark"
	static var path: WritableKeyPath<LargeBenchSchema, TableStorage<Self>> { \.padding3 }
}

private enum Padding4: TableDescriptor {
	typealias Key = Int
	typealias Value = Int
	static let owner = "benchmark"
	static var path: WritableKeyPath<LargeBenchSchema, TableStorage<Self>> { \.padding4 }
}

private enum Padding5: TableDescriptor {
	typealias Key = Int
	typealias Value = Int
	static let owner = "benchmark"
	static var path: WritableKeyPath<LargeBenchSchema, TableStorage<Self>> { \.padding5 }
}

private enum Padding6: TableDescriptor {
	typealias Key = Int
	typealias Value = Int
	static let owner = "benchmark"
	static var path: WritableKeyPath<LargeBenchSchema, TableStorage<Self>> { \.padding6 }
}

private enum Padding7: TableDescriptor {
	typealias Key = Int
	typealias Value = Int
	static let owner = "benchmark"
	static var path: WritableKeyPath<LargeBenchSchema, TableStorage<Self>> { \.padding7 }
}

private enum Padding8: TableDescriptor {
	typealias Key = Int
	typealias Value = Int
	static let owner = "benchmark"
	static var path: WritableKeyPath<LargeBenchSchema, TableStorage<Self>> { \.padding8 }
}

private enum Padding9: TableDescriptor {
	typealias Key = Int
	typealias Value = Int
	static let owner = "benchmark"
	static var path: WritableKeyPath<LargeBenchSchema, TableStorage<Self>> { \.padding9 }
}

private enum Padding10: TableDescriptor {
	typealias Key = Int
	typealias Value = Int
	static let owner = "benchmark"
	static var path: WritableKeyPath<LargeBenchSchema, TableStorage<Self>> { \.padding10 }
}

private enum Padding11: TableDescriptor {
	typealias Key = Int
	typealias Value = Int
	static let owner = "benchmark"
	static var path: WritableKeyPath<LargeBenchSchema, TableStorage<Self>> { \.padding11 }
}

private enum Padding12: TableDescriptor {
	typealias Key = Int
	typealias Value = Int
	static let owner = "benchmark"
	static var path: WritableKeyPath<LargeBenchSchema, TableStorage<Self>> { \.padding12 }
}

private enum Padding13: TableDescriptor {
	typealias Key = Int
	typealias Value = Int
	static let owner = "benchmark"
	static var path: WritableKeyPath<LargeBenchSchema, TableStorage<Self>> { \.padding13 }
}

private enum Padding14: TableDescriptor {
	typealias Key = Int
	typealias Value = Int
	static let owner = "benchmark"
	static var path: WritableKeyPath<LargeBenchSchema, TableStorage<Self>> { \.padding14 }
}

private enum Padding15: TableDescriptor {
	typealias Key = Int
	typealias Value = Int
	static let owner = "benchmark"
	static var path: WritableKeyPath<LargeBenchSchema, TableStorage<Self>> { \.padding15 }
}

private enum Padding16: TableDescriptor {
	typealias Key = Int
	typealias Value = Int
	static let owner = "benchmark"
	static var path: WritableKeyPath<LargeBenchSchema, TableStorage<Self>> { \.padding16 }
}

private enum Padding17: TableDescriptor {
	typealias Key = Int
	typealias Value = Int
	static let owner = "benchmark"
	static var path: WritableKeyPath<LargeBenchSchema, TableStorage<Self>> { \.padding17 }
}

private enum Padding18: TableDescriptor {
	typealias Key = Int
	typealias Value = Int
	static let owner = "benchmark"
	static var path: WritableKeyPath<LargeBenchSchema, TableStorage<Self>> { \.padding18 }
}

private enum Padding19: TableDescriptor {
	typealias Key = Int
	typealias Value = Int
	static let owner = "benchmark"
	static var path: WritableKeyPath<LargeBenchSchema, TableStorage<Self>> { \.padding19 }
}

private enum Padding20: TableDescriptor {
	typealias Key = Int
	typealias Value = Int
	static let owner = "benchmark"
	static var path: WritableKeyPath<LargeBenchSchema, TableStorage<Self>> { \.padding20 }
}

private enum Padding21: TableDescriptor {
	typealias Key = Int
	typealias Value = Int
	static let owner = "benchmark"
	static var path: WritableKeyPath<LargeBenchSchema, TableStorage<Self>> { \.padding21 }
}

private enum Padding22: TableDescriptor {
	typealias Key = Int
	typealias Value = Int
	static let owner = "benchmark"
	static var path: WritableKeyPath<LargeBenchSchema, TableStorage<Self>> { \.padding22 }
}

private enum Padding23: TableDescriptor {
	typealias Key = Int
	typealias Value = Int
	static let owner = "benchmark"
	static var path: WritableKeyPath<LargeBenchSchema, TableStorage<Self>> { \.padding23 }
}

private enum Padding24: TableDescriptor {
	typealias Key = Int
	typealias Value = Int
	static let owner = "benchmark"
	static var path: WritableKeyPath<LargeBenchSchema, TableStorage<Self>> { \.padding24 }
}

private enum Padding25: TableDescriptor {
	typealias Key = Int
	typealias Value = Int
	static let owner = "benchmark"
	static var path: WritableKeyPath<LargeBenchSchema, TableStorage<Self>> { \.padding25 }
}

private enum Padding26: TableDescriptor {
	typealias Key = Int
	typealias Value = Int
	static let owner = "benchmark"
	static var path: WritableKeyPath<LargeBenchSchema, TableStorage<Self>> { \.padding26 }
}

private enum Padding27: TableDescriptor {
	typealias Key = Int
	typealias Value = Int
	static let owner = "benchmark"
	static var path: WritableKeyPath<LargeBenchSchema, TableStorage<Self>> { \.padding27 }
}

private enum Padding28: TableDescriptor {
	typealias Key = Int
	typealias Value = Int
	static let owner = "benchmark"
	static var path: WritableKeyPath<LargeBenchSchema, TableStorage<Self>> { \.padding28 }
}

private enum Padding29: TableDescriptor {
	typealias Key = Int
	typealias Value = Int
	static let owner = "benchmark"
	static var path: WritableKeyPath<LargeBenchSchema, TableStorage<Self>> { \.padding29 }
}
