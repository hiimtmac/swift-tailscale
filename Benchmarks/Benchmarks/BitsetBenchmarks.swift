// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Inputs adapted from tailscale-rs v0.6.1, ts_bitset/benches/bitset256.rs.
// Keep aligned with RustReference/benches/bitset.rs.

import Benchmark
import Bits
private let inputs: [Bitset256] = {
	let patterns: [Bitset256] = [
		Bitset256(words: [0xAA, 0xAA, 0xAA, 0xAA]),
		Bitset256(words: [0xFFF, 0xFFF, 0xFFF, 0xFFF]),
		.empty,
		Bitset256(words: [0, 0, 0, 1]),
		Bitset256(words: [0, 0, 1, 0]),
		Bitset256(words: [0, 1, 0, 0]),
		Bitset256(words: [1, 0, 0, 0]),
	]
	return (0..<1024).map { patterns[$0 % patterns.count] }
}()

// One non-inlined kernel per sample keeps the traversal measurable without
// putting language-specific optimizer barriers around each tiny operation.
@inline(never)
private func rank(_ input: Span<Bitset256>) -> Int {
	let positions: InlineArray<6, Int> = [255, 181, 117, 53, 1, 0]
	var total = 0
	for i in 0..<input.count { total += input[i].rank256(positions[i % 6]) }
	return total
}

@inline(never)
private func count(_ input: Span<Bitset256>) -> Int {
	var total = 0
	for i in 0..<input.count { total += input[i].countOnes }
	return total
}

@inline(never)
private func bitwise(_ input: Span<Bitset256>) -> Int {
	var total = 0
	for i in 0..<input.count {
		let other = input[(i + 1) % input.count]
		total += (input[i] | other).countOnes
		total += (input[i] & other).countOnes
		total += (~input[i]).countOnes
	}
	return total
}

@inline(never)
private func search(_ input: Span<Bitset256>) -> Int {
	var total = 0
	for i in 0..<input.count {
		let other = input[(i + 1) % input.count]
		total += input[i].firstSet ?? 256
		total += input[i].nextSet(0) ?? 256
		total += input[i].lastSet ?? 256
		total += input[i].intersectionTop(other) ?? 256
		total += input[i].intersects(other) ? 1 : 0
	}
	return total
}

@inline(never)
private func iteration(_ input: Span<Bitset256>) -> Int {
	var total = 0
	for i in 0..<input.count {
		let view = input[i].bits()
		#if APPLE_26_SUBSTITUTES
			var bitIterator = view.makeBorrowingIterator()
			while let bit = bitIterator.next() { total += bit }
		#else
			for bit in view { total += bit }
		#endif
	}
	return total
}

@inline(never)
private func shifts(_ input: Span<Bitset256>) -> Int {
	var total = 0
	for i in 0..<input.count {
		let amount = UInt32(i % 257)
		total += input[i].unboundedShiftLeft(amount).countOnes
		total += input[i].unboundedShiftRight(amount).countOnes
	}
	return total
}

@inline(never)
private func setClear(_ input: Span<Bitset256>) -> Int {
	var total = 0
	for i in 0..<input.count {
		var bits = input[i]
		bits.set(i % 256)
		bits.clear((i + 1) % 256)
		total += bits.test(i % 256) ? 1 : 0
		total += bits.countOnes
	}
	return total
}

extension Runner {
	static func registerBitsetBenchmarks() {
		let kernels: [(String, Int, @Sendable (Span<Bitset256>) -> Int)] = [
			("rank256", 4_335, rank), ("countOnes", 9_992, count), ("bitwise", 272_136, bitwise),
			("search", 593_564, search), ("iteration", 1_007_448, iteration), ("shifts", 10_027, shifts),
			("setClear", 11_960, setClear),
		]
		for (name, checksum, kernel) in kernels {
			precondition(kernel(inputs.span) == checksum, "benchmark checksum mismatch")
			Benchmark(
				"bitset.\(name)",
				configuration: .init(
					metrics: [.wallClock, .mallocCountTotal],
					maxDuration: .seconds(3),
					maxIterations: 1_000_000,
					thresholds: [
						.wallClock: .init(relative: [.p50: 5]),
						.mallocCountTotal: .init(absolute: [.p50: 0]),
					]
				)
			) { _ in
				blackHole(kernel(inputs.span))
			}
		}
	}
}
