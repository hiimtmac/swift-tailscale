// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Match RustReference/benches/hkdf.rs; input construction is not timed.

import Benchmark
import Compatibility
import CryptoPrimitives
private let kdfInputs: UniqueArray<UInt8> = {
	var values = UniqueArray<UInt8>()
	values.reserveCapacity(256 * 1024)
	for i in 0..<256 {
		for j in 0..<1024 { values.append(UInt8(truncatingIfNeeded: i + j * 31)) }
	}
	return values
}()

@inline(never)
private func hmacBatch(
	_ inputs: Span<UInt8>,
	count: Int
) -> Int {
	var total = 0
	for i in 0..<(inputs.count / 1024) {
		let start = i * 1024
		let digest = HMACBlake2s256.authenticate(
			inputs.extracting(start..<(start + count)),
			key: inputs.extracting(start..<(start + 32))
		)
		blackHole(digest)
		total += Int(digest[0]) + Int(digest[31])
	}
	return total
}

@inline(never)
private func hkdfBatch(
	_ inputs: Span<UInt8>,
	count: Int
) -> Int {
	var total = 0
	for i in 0..<(inputs.count / 1024) {
		let start = i * 1024
		let kdf = HKDFBlake2s256(
			salt: inputs.extracting(start..<(start + 32)),
			inputKeyMaterial: inputs.extracting((start + 32)..<(start + 64))
		)
		var output = InlineArray<96, UInt8>(repeating: 0)
		var storage = output.mutableSpan
		var destination = storage._mutatingExtracting(..<count)
		try! kdf.expand(into: &destination)
		blackHole(output)
		total += Int(output[0]) + Int(output[count - 1])
	}
	return total
}

extension Runner {
	static func registerHKDFBenchmarks() {
		let configuration = Benchmark.Configuration(
			metrics: [.wallClock, .mallocCountTotal, .mallocBytesCount],
			maxDuration: .seconds(3),
			maxIterations: 1_000_000,
			thresholds: [
				.wallClock: .init(relative: [.p50: 5]),
				.mallocCountTotal: .init(absolute: [.p50: 0]),
			]
		)
		for (count, expected) in [(32, 63_869), (1024, 63_546)] {
			precondition(hmacBatch(kdfInputs.span, count: count) == expected)
			Benchmark("hmacBlake2s.\(count)", configuration: configuration) { _ in
				blackHole(hmacBatch(kdfInputs.span, count: count))
			}
		}
		for (count, expected) in [(32, 63_847), (64, 65_351), (96, 63_113)] {
			precondition(hkdfBatch(kdfInputs.span, count: count) == expected)
			Benchmark("hkdfBlake2s.\(count)", configuration: configuration) { _ in
				blackHole(hkdfBatch(kdfInputs.span, count: count))
			}
		}
	}
}
