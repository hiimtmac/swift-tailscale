// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// ts_dynbitset v0.6.1 workloads.
// Keep aligned with RustReference/benches/dynbitset.rs.

import Benchmark
import BitCollections
import Compatibility

private struct DynamicBits: ~Copyable, Sendable {
	private var storage = BitSet()

	init() {}

	init(bits: Span<Int>) {
		#if APPLE_26_SUBSTITUTES
			for index in bits.indices {
				let bit = bits[index]
				storage.insert(bit)
			}
		#else
			for bit in bits { storage.insert(bit) }
		#endif
	}

	private init(storage: BitSet) {
		self.storage = storage
	}

	func clone() -> Self {
		Self(storage: storage)
	}

	mutating func shrinkToFit() {
		storage = BitSet(storage.lazy.map(\.self))
	}

	mutating func zeroFrom(_ bit: Int) {
		storage.formIntersection(0..<bit)
	}

	mutating func clearAll() {
		storage.formIntersection(BitSet())
	}

	mutating func set(_ bit: Int) {
		storage.insert(bit)
	}

	mutating func clear(_ bit: Int) {
		storage.remove(bit)
	}

	func test(_ bit: Int) -> Bool {
		storage.contains(bit)
	}

	func nextSet(_ bit: Int) -> Int? {
		storage[members: bit...].first
	}

	var firstSet: Int? { storage.first }
	var lastSet: Int? { storage.last }
	var countOnes: Int { storage.count }

	mutating func formUnion(_ other: borrowing Self) {
		storage.formUnion(other.storage)
	}

	mutating func formIntersection(_ other: borrowing Self) {
		storage.formIntersection(other.storage)
	}

	func bits() -> BitSet {
		storage
	}
}

private func makeInputs(width: Int) -> UniqueArray<DynamicBits> {
	var result = UniqueArray<DynamicBits>()
	result.reserveCapacity(1024)
	for i in 0..<1024 {
		let indices: InlineArray<3, Int> = [i % width, (i * 7 + 3) % width, width - 1]
		result.append(DynamicBits(bits: indices.span))
	}
	return result
}

private func makeDenseInputs() -> UniqueArray<DynamicBits> {
	var result = UniqueArray<DynamicBits>()
	result.reserveCapacity(1024)
	for _ in 0..<1024 {
		var bits = DynamicBits()
		for bit in 0..<64 { bits.set(bit) }
		result.append(bits)
	}
	return result
}

private let denseInputs = makeDenseInputs()
private let inlineInputs = makeInputs(width: 64)
private let heapInputs = makeInputs(width: 4097)

@inline(never)
private func queries(
	_ input: Span<DynamicBits>,
	width: Int
) -> Int {
	var total = 0
	for i in 0..<input.count {
		total += input[i].countOnes
		total += input[i].test(i % width) ? 1 : 0
		total += input[i].nextSet(i % width) ?? width
		total += input[i].firstSet ?? width
		total += input[i].lastSet ?? width
	}
	return total
}

@inline(never)
private func iteration(_ input: Span<DynamicBits>) -> Int {
	var total = 0
	for i in 0..<input.count {
		total += sumBits(input[i])
	}
	return total
}

private func sumBits(_ bits: borrowing DynamicBits) -> Int {
	let view = bits.bits()
	var total = 0
	for bit in view { total += bit }
	return total
}

@inline(never)
private func algebra(_ input: Span<DynamicBits>) -> Int {
	var result = DynamicBits()
	var total = 0
	for i in 0..<input.count {
		result.clearAll()
		result.formUnion(input[i])
		result.formIntersection(input[(i + 1) % input.count])
		total += result.countOnes
	}
	return total
}

@inline(never)
private func mutation(width: Int) -> Int {
	var result = DynamicBits()
	var total = 0
	for i in 0..<1024 {
		result.clearAll()
		result.set(width - 1)
		result.set(i % width)
		result.clear(width - 1)
		total += result.countOnes
		total += result.test(i % width) ? 1 : 0
	}
	return total
}

@inline(never)
private func cloneAndShrink(_ input: Span<DynamicBits>) -> Int {
	var total = 0
	for i in 0..<input.count {
		var copy = input[i].clone()
		copy.zeroFrom(64)
		copy.shrinkToFit()
		total += copy.countOnes
	}
	return total
}

// Paired component probes use the same low-bit observation at each stage.
// The original cloneAndShrink/count workload remains unchanged.
@inline(never)
private func cloneOnly(_ input: Span<DynamicBits>) -> Int {
	var total = 0
	for i in 0..<input.count {
		let copy = input[i].clone()
		total += copy.test(i % 64) ? 1 : 0
	}
	return total
}

@inline(never)
private func cloneZeroFrom(_ input: Span<DynamicBits>) -> Int {
	var total = 0
	for i in 0..<input.count {
		var copy = input[i].clone()
		copy.zeroFrom(64)
		total += copy.test(i % 64) ? 1 : 0
	}
	return total
}

@inline(never)
private func cloneShrinkProbe(_ input: Span<DynamicBits>) -> Int {
	var total = 0
	for i in 0..<input.count {
		var copy = input[i].clone()
		copy.zeroFrom(64)
		copy.shrinkToFit()
		total += copy.test(i % 64) ? 1 : 0
	}
	return total
}

extension Runner {
	static func registerCollectionBitsetBenchmarks() {
		let kernels: [(String, Int, @Sendable () -> Int)] = [
			("heap.cloneOnly", 64, { cloneOnly(heapInputs.span) }),
			("heap.cloneZeroFrom", 64, { cloneZeroFrom(heapInputs.span) }),
			("heap.cloneShrinkProbe", 64, { cloneShrinkProbe(heapInputs.span) }),
			("heap.cloneShrink", 82, { cloneAndShrink(heapInputs.span) }),
			("inline.queries", 123232, { queries(inlineInputs.span, width: 64) }),
			("heap.queries", 5_217_238, { queries(heapInputs.span, width: 4097) }),
			("inline.denseIteration", 2_064_384, { iteration(denseInputs.span) }),
			("inline.iteration", 127008, { iteration(inlineInputs.span) }),
			("heap.iteration", 6_589_001, { iteration(heapInputs.span) }),
			("inline.algebra", 1088, { algebra(inlineInputs.span) }),
			("heap.algebra", 1024, { algebra(heapInputs.span) }),
			("inline.mutation", 2016, { mutation(width: 64) }),
			("heap.mutation", 2048, { mutation(width: 4097) }),
		]
		for (name, checksum, kernel) in kernels {
			precondition(kernel() == checksum, "dynamic bitset benchmark checksum mismatch")
			Benchmark(
				"reuse.bitset.\(name)",
				configuration: .init(
					metrics: [.wallClock, .mallocCountTotal],
					maxDuration: .seconds(3),
					maxIterations: 1_000_000,
					thresholds: [
						.wallClock: .init(relative: [.p50: 5]),
						.mallocCountTotal: .init(absolute: [.p50: 0]),
					]
				)
			) { _ in blackHole(kernel()) }
		}
	}
}
