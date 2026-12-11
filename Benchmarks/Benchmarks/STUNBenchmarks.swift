// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Benchmark
import Control
import Transport
import TransportNative

@inline(never)
private func stunRead(_ bytes: Span<UInt8>) -> Int {
	guard let response = try? STUN.decode(bytes) else { return 1 }
	return Int(response.transaction.bytes[0]) + Int(response.address.port)
		+ Int(UInt8(truncatingIfNeeded: response.address.ip.number))
}

@inline(never)
private func stunWrite(_ byte: UInt8) -> Int {
	let bytes = STUN.request(transaction: STUNTransactionID(bytes: .init(repeating: byte)))
	var result = bytes.count
	#if APPLE_26_SUBSTITUTES
		let valueSpan = bytes.span
		for index in valueSpan.indices {
			let value = valueSpan[index]
			result &+= Int(value)
		}
	#else
		for value in bytes { result &+= Int(value) }
	#endif
	return result
}

extension Runner {
	static func registerSTUNBenchmarks() {
		let configuration = Benchmark.Configuration(
			metrics: [.wallClock, .mallocCountTotal, .mallocBytesCount],
			maxDuration: .seconds(3),
			maxIterations: 1_000_000,
			thresholds: [
				.wallClock: .init(relative: [.p50: 5]),
				.mallocCountTotal: .init(absolute: [.p50: 0]),
			]
		)
		precondition(stunWrite(7) * 64 == 139712)
		Benchmark("stun.request64", configuration: configuration) { _ in
			var total = 0
			for _ in 0..<64 { total &+= stunWrite(identity(7)) }
			blackHole(total)
		}
		let mask: [UInt8] = [0x21, 0x12, 0xa4, 0x42] + [UInt8](repeating: 7, count: 12)
		let ip4: [UInt8] = [203, 0, 113, 7]
		let address4: [UInt8] =
			[0, 0x20, 0, 8, 0, 1, 0xf5, 0x23]
			+ (0..<4).map { ip4[$0] ^ mask[$0] }
		let address6: [UInt8] =
			[0, 0x20, 0, 20, 0, 2, 0xf5, 0x23]
			+ (0..<16).map { UInt8(7) ^ mask[$0] }
		let unknown = [UInt8](repeating: 0, count: 16).flatMap { _ -> [UInt8] in
			[0x77, 0x77, 0, 3, 1, 2, 3, 0]
		}
		let names = ["ipv4", "ipv6", "attributes16", "truncated"]
		let attributes = [address4, address6, unknown + address4, address4]
		for i in 0..<4 {
			let length = attributes[i].count + (i == 3 ? 4 : 0)
			let bytes: [UInt8] =
				[1, 1, UInt8(length >> 8), UInt8(truncatingIfNeeded: length)] + mask + attributes[i]
			precondition(stunRead(bytes.span) == (i == 3 ? 1 : 54335))
			Benchmark("stun.\(names[i]).read64", configuration: configuration) { _ in
				var total = 0
				for _ in 0..<64 { total &+= stunRead(bytes.span.extracting(..<identity(bytes.count))) }
				blackHole(total)
			}
		}
	}
}
