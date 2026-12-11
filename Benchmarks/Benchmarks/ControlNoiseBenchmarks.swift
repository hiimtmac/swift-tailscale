// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Benchmark
import CryptoPrimitives
import NIOCore
import Noise

@inline(never)
private func controlNoiseRoundtrip(_ payload: Span<UInt8>) -> Int {
	var tx = ControlRecordCodec<ControlTx>(cipher: ChaCha20Poly1305(key: InlineArray(repeating: 7)))
	var rx = ControlRecordCodec<ControlRx>(cipher: ChaCha20Poly1305(key: InlineArray(repeating: 7)))
	var wire = ByteBuffer()
	var total = 0
	for _ in 0..<64 {
		try! tx.encode(payload, into: &wire)
		while let plain = try! rx.decode(from: &wire) {
			let bytes = plain.readableBytesUInt8Span
			total += bytes.count + Int(bytes[0]) + Int(bytes[bytes.count - 1])
			blackHole(plain)
		}
		wire.clear()
	}
	return total
}

extension Runner {
	static func registerControlNoiseBenchmarks() {
		let configuration = Benchmark.Configuration(
			metrics: [.wallClock, .mallocCountTotal, .mallocBytesCount],
			maxDuration: .seconds(3),
			maxIterations: 1_000_000,
			thresholds: [
				.wallClock: .init(relative: [.p50: 5]),
				.mallocCountTotal: .init(absolute: [.p50: 0]),
			]
		)
		for count in [64, 4077, 16384] {
			let payload = (0..<count).map { UInt8(truncatingIfNeeded: $0 * 17 + 3) }
			var expected = 0
			for offset in stride(from: 0, to: count, by: 4077) {
				let length = min(4077, count - offset)
				expected += length + Int(payload[offset]) + Int(payload[offset + length - 1])
			}
			precondition(controlNoiseRoundtrip(payload.span) == expected * 64)
			Benchmark("controlNoise.roundtrip.\(count)", configuration: configuration) { _ in
				blackHole(controlNoiseRoundtrip(payload.span))
			}
		}
	}
}
