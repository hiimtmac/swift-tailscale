// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Match RustReference/benches/blake2s.rs; input construction is not timed.

import Benchmark
import Compatibility
import CryptoPrimitives
private let hashInputs: UniqueArray<UInt8> = {
	var values = UniqueArray<UInt8>()
	values.reserveCapacity(256 * 1024)
	for i in 0..<256 {
		for j in 0..<1024 {
			values.append(UInt8(truncatingIfNeeded: i + j * 31))
		}
	}
	return values
}()

@inline(never)
private func hashBatch(
	_ inputs: Span<UInt8>,
	count: Int,
	chunkSize: Int
) -> Int {
	var total = 0
	for i in 0..<(inputs.count / 1024) {
		let start = i * 1024
		let input = inputs.extracting(start..<(start + count))
		var hash = Blake2s256()
		var offset = 0
		while offset < count {
			let end = min(offset + chunkSize, count)
			hash.update(input.extracting(offset..<end))
			offset = end
		}
		let digest = hash.finalize()
		blackHole(digest)
		total += Int(digest[0]) + Int(digest[31])
	}
	return total
}

extension Runner {
	static func registerBlake2sBenchmarks() {
		let configuration = Benchmark.Configuration(
			metrics: [.wallClock, .mallocCountTotal, .mallocBytesCount],
			maxDuration: .seconds(3),
			maxIterations: 1_000_000,
			thresholds: [
				.wallClock: .init(relative: [.p50: 5]),
				.mallocCountTotal: .init(absolute: [.p50: 0]),
			]
		)
		for (name, count, chunkSize, expected) in [
			("32", 32, 32, 68_256),
			("64", 64, 64, 66_315),
			("128", 128, 128, 66_426),
			("1024", 1024, 1024, 66_075),
			("1024Chunked", 1024, 31, 66_075),
		] {
			precondition(hashBatch(hashInputs.span, count: count, chunkSize: chunkSize) == expected)
			Benchmark("blake2s.\(name)", configuration: configuration) { _ in
				blackHole(hashBatch(hashInputs.span, count: count, chunkSize: chunkSize))
			}
		}
	}
}
