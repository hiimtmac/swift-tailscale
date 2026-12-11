// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Match RustReference/benches/bart_bitmap.rs: 1,024 queries per batch.

import BART
import Benchmark
import Bits
import Compatibility
private struct BitmapInput {
	let octet: UInt8
	let length: UInt8
	let coverageIndex: BaseIndex
	let occupied: Bitset256
}

private let bitmapInputs: UniqueArray<BitmapInput> = {
	var inputs = UniqueArray<BitmapInput>()
	inputs.reserveCapacity(1024)
	for i in 0..<1024 {
		var occupied = Bitset256.empty
		for bit in 0..<256 where (bit * 37 + i * 11) % 17 < i % 17 { occupied.set(bit) }
		inputs.append(
			BitmapInput(
				octet: UInt8(truncatingIfNeeded: i * 73),
				length: UInt8(i % 8),
				coverageIndex: BaseIndex(UInt8(i % 255 + 1)),
				occupied: occupied
			)
		)
	}
	return inputs
}()

private let bitmapPrefixes: Array256<Int> = {
	var result = Array256<Int>()
	for index in 1...255 where index % 3 == 1 { result.insert(UInt8(index), index * 19) }
	return result
}()

@inline(never)
private func baseIndexBatch(_ inputs: Span<BitmapInput>) -> Int {
	var total = 0
	#if APPLE_26_SUBSTITUTES
		for inputIndex in inputs.indices {
			let input = inputs[inputIndex]
			let index = BaseIndex(octet: input.octet, prefixLength: input.length)
			let prefix = index.prefix
			total +=
				Int(index.rawValue) + Int(prefix.octet) + Int(prefix.length) + Int(index.range.upperBound)
		}
	#else
		for input in inputs {
			let index = BaseIndex(octet: input.octet, prefixLength: input.length)
			let prefix = index.prefix
			total +=
				Int(index.rawValue) + Int(prefix.octet) + Int(prefix.length) + Int(index.range.upperBound)
		}
	#endif
	return total
}

@inline(never)
private func lpmRankBatch(_ inputs: Span<BitmapInput>) -> Int {
	var total = 0
	#if APPLE_26_SUBSTITUTES
		for inputPosition in inputs.indices {
			let input = inputs[inputPosition]
			let mask = BaseIndex(prefix7: input.octet).matchingPrefixes
			if let match = input.occupied.intersectionTop(mask) {
				total += match + input.occupied.rank256(match)
			} else {
				total += 256
			}
		}
	#else
		for input in inputs {
			let mask = BaseIndex(prefix7: input.octet).matchingPrefixes
			if let match = input.occupied.intersectionTop(mask) {
				total += match + input.occupied.rank256(match)
			} else {
				total += 256
			}
		}
	#endif
	return total
}

@inline(never)
private func allotBatch(_ inputs: Span<BitmapInput>) -> Int {
	var total = 0
	#if APPLE_26_SUBSTITUTES
		for inputPosition in inputs.indices {
			let input = inputs[inputPosition]
			total += (input.occupied & input.coverageIndex.coveredPrefixes).countOnes
			total += (input.occupied & input.coverageIndex.coveredFringe).countOnes
		}
	#else
		for input in inputs {
			total += (input.occupied & input.coverageIndex.coveredPrefixes).countOnes
			total += (input.occupied & input.coverageIndex.coveredFringe).countOnes
		}
	#endif
	return total
}

@inline(never)
private func packedPrefixBatch(
	_ inputs: Span<BitmapInput>,
	prefixes: borrowing Array256<Int>
) -> Int {
	var total = 0
	#if APPLE_26_SUBSTITUTES
		for inputIndex in inputs.indices {
			let input = inputs[inputIndex]
			if let match = prefixes.intersectionTop(BaseIndex(prefix7: input.octet).matchingPrefixes) {
				total += prefixes.get(match)!
			}
		}
	#else
		for input in inputs {
			if let match = prefixes.intersectionTop(BaseIndex(prefix7: input.octet).matchingPrefixes) {
				total += prefixes.get(match)!
			}
		}
	#endif
	return total
}

extension Runner {
	static func registerBARTBitmapBenchmarks() {
		let configuration = Benchmark.Configuration(
			metrics: [.wallClock, .mallocCountTotal, .mallocBytesCount],
			maxDuration: .seconds(3),
			maxIterations: 1_000_000,
			thresholds: [
				.wallClock: .init(relative: [.p50: 5]),
				.mallocCountTotal: .init(absolute: [.p50: 0]),
			]
		)
		// Independent byte/prefix arithmetic supplies these checksums.
		precondition(baseIndexBatch(bitmapInputs.span) == 314_688)
		precondition(lpmRankBatch(bitmapInputs.span) == 216_648)
		precondition(allotBatch(bitmapInputs.span) == 5_671)
		precondition(packedPrefixBatch(bitmapInputs.span, prefixes: bitmapPrefixes) == 2_059_144)
		Benchmark("bart.baseIndex", configuration: configuration) { _ in
			blackHole(baseIndexBatch(bitmapInputs.span))
		}
		Benchmark("bart.lpmRank", configuration: configuration) { _ in
			blackHole(lpmRankBatch(bitmapInputs.span))
		}
		Benchmark("bart.allot", configuration: configuration) { _ in
			blackHole(allotBatch(bitmapInputs.span))
		}
		Benchmark("bart.packedPrefix", configuration: configuration) { _ in
			blackHole(packedPrefixBatch(bitmapInputs.span, prefixes: bitmapPrefixes))
		}
	}
}
