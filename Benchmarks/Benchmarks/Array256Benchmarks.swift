// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// ts_array256 v0.6.1 workloads.
// Keep aligned with RustReference/benches/array256.rs.

import Benchmark
import Bits
import Compatibility
private typealias SparseArray = Array256<Int>

private func makeInputs(stride: Int) -> UniqueArray<SparseArray> {
	var inputs = UniqueArray<SparseArray>()
	inputs.reserveCapacity(1024)
	for i in 0..<1024 {
		var array = SparseArray()
		for index in Swift::stride(from: 0, to: 256, by: stride) {
			array.insert(UInt8(index), index + i)
		}
		inputs.append(array)
	}
	return inputs
}

private let sparseInputs = makeInputs(stride: 16)
private let denseInputs = makeInputs(stride: 1)

@inline(never)
private func lookup(_ inputs: Span<SparseArray>) -> Int {
	var total = 0
	for i in 0..<inputs.count {
		let index = UInt8(i % 256)
		total += inputs[i].get(index) ?? 0
		total += inputs[i].test(index) ? 1 : 0
		total += inputs[i].count
	}
	return total
}

@inline(never)
private func iteration(_ inputs: Span<SparseArray>) -> Int {
	var total = 0
	for i in 0..<inputs.count {
		inputs[i].forEachEntry { index, value in total += Int(index) + value }
	}
	return total
}

@inline(never)
private func suffix(_ inputs: Span<SparseArray>) -> Int {
	var total = 0
	for i in 0..<inputs.count {
		inputs[i].forEachEntry(after: UInt8(i % 256)) { index, value in total += Int(index) + value }
	}
	return total
}

@inline(never)
private func clone(_ inputs: Span<SparseArray>) -> Int {
	var total = 0
	for i in 0..<inputs.count {
		var copy = inputs[i].clone()
		copy.withMutableValue(at: 0) { $0 += 1 }
		total += copy.get(0) ?? 0
		total += copy.count
	}
	return total
}

// Component probes keep the original clone workload unchanged. Both observe
// element zero and count, including destruction, but omit its mutation step.
@inline(never)
private func cloneRead(_ inputs: Span<SparseArray>) -> Int {
	var total = 0
	for i in 0..<inputs.count {
		let copy = inputs[i].clone()
		total += copy.get(0) ?? 0
		total += copy.count
	}
	return total
}

private func storageInputs(_ inputs: Span<SparseArray>) -> UniqueArray<UniqueArray<Int>> {
	var result = UniqueArray<UniqueArray<Int>>()
	result.reserveCapacity(inputs.count)
	for i in 0..<inputs.count {
		var values = UniqueArray<Int>()
		values.reserveCapacity(inputs[i].count)
		inputs[i].forEachEntry { _, value in values.append(value) }
		result.append(values)
	}
	return result
}

private let sparseStorage = storageInputs(sparseInputs.span)
private let denseStorage = storageInputs(denseInputs.span)

@inline(never)
private func storageClone(_ inputs: Span<UniqueArray<Int>>) -> Int {
	var total = 0
	for i in 0..<inputs.count {
		let copy = inputs[i].clone()
		total += copy[0] + copy.count
	}
	return total
}

@inline(never)
private func mutation() -> Int {
	var array = SparseArray()
	var total = 0
	for i in 0..<1024 {
		let index = UInt8((i * 73) % 256)
		total += array.insert(index, i) ?? 0
		total += array.insert(index, i + 1) ?? 0
		total += array.remove(index &+ 128) ?? 0
		total += array.count
		if i % 256 == 255 { array.clear() }
	}
	return total
}

private var configuration: Benchmark.Configuration {
	.init(
		metrics: [.wallClock, .mallocCountTotal],
		maxDuration: .seconds(3),
		maxIterations: 1_000_000,
		thresholds: [
			.wallClock: .init(relative: [.p50: 5]),
			.mallocCountTotal: .init(absolute: [.p50: 0]),
		]
	)
}

extension Runner {
	static func registerArray256Benchmarks() {
		let kernels: [(String, Int, Int, @Sendable (Span<SparseArray>) -> Int)] = [
			("lookup", 56_384, 917_504, lookup),
			("iteration", 12_312_576, 200_933_376, iteration),
			("suffix", 6_119_680, 105_666_560, suffix),
			("clone", 541_184, 786_944, clone),
			("cloneRead", 540_160, 785_920, cloneRead),
		]
		for (name, sparseChecksum, denseChecksum, kernel) in kernels {
			for dense in [false, true] {
				let input = dense ? denseInputs.span : sparseInputs.span
				let expected = dense ? denseChecksum : sparseChecksum
				precondition(kernel(input) == expected, "array256 checksum mismatch: \(name)")
				Benchmark("array256.\(dense ? "dense" : "sparse").\(name)", configuration: configuration) {
					_ in
					blackHole(kernel(dense ? denseInputs.span : sparseInputs.span))
				}
			}
		}
		for dense in [false, true] {
			let input = dense ? denseStorage.span : sparseStorage.span
			precondition(storageClone(input) == (dense ? 785_920 : 540_160))
			Benchmark("array256.\(dense ? "dense" : "sparse").storageClone", configuration: configuration) { _ in
				blackHole(storageClone(dense ? denseStorage.span : sparseStorage.span))
			}
		}
		precondition(mutation() == 851_968)
		Benchmark("array256.mutation", configuration: configuration) { _ in blackHole(mutation()) }
	}
}
