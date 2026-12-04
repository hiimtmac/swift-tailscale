// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Match RustReference/benches/ipv6.rs; construction is not timed.

import Benchmark
import Compatibility
import Wire
private let ipv6Inputs: UniqueArray<UInt8> = {
	var bytes = UniqueArray<UInt8>()
	bytes.reserveCapacity(1024 * 64)
	for i in 0..<1024 {
		for j in 0..<64 { bytes.append(UInt8(truncatingIfNeeded: i * 17 + j * 31)) }
		bytes[i * 64] = 0x60 | (bytes[i * 64] & 15)
	}
	return bytes
}()

@inline(never)
private func ipv6Batch(
	_ input: Span<UInt8>,
	mode: Int
) -> Int {
	var total = 0
	for i in 0..<1024 {
		let count = mode == 2 ? i % 40 : 40
		let start = i * 64
		let bytes = input.extracting(start..<(start + count))
		do {
			let view = try IPv6HeaderView(bytes)
			if mode == 0 {
				total += view.headerLength
			} else {
				let source = view.source
				let destination = view.destination
				total += Int(view.version) + Int(view.trafficClass) + Int(view.dscp) + Int(view.ecn)
				total += Int(view.flowLabel) + Int(view.payloadLength)
				total += Int(view.nextHeader) + Int(view.hopLimit)
				let sourceBytes = source.span
				let destinationBytes = destination.span
				for j in 0..<16 { total += Int(sourceBytes[j]) + Int(destinationBytes[j]) }
			}
		} catch {
			switch error {
			case .truncated(let required, let actual): total += required + actual
			case .unexpectedVersion(let version): total += Int(version)
			}
		}
		blackHole(total)
	}
	return total
}

extension Runner {
	static func registerIPv6Benchmarks() {
		let configuration = Benchmark.Configuration(
			metrics: [.wallClock, .mallocCountTotal, .mallocBytesCount],
			maxDuration: .seconds(3),
			maxIterations: 1_000_000,
			thresholds: [
				.wallClock: .init(relative: [.p50: 5]),
				.mallocCountTotal: .init(absolute: [.p50: 0]),
			]
		)
		for (name, mode, expected) in [
			("validate", 0, 40_960), ("fields", 1, 575_033_856), ("truncated", 2, 60_736),
		] {
			let actual = ipv6Batch(ipv6Inputs.span, mode: mode)
			precondition(actual == expected, "IPv6 benchmark checksum: \(name) \(actual)")
			Benchmark("ipv6.\(name)", configuration: configuration) { _ in
				blackHole(ipv6Batch(ipv6Inputs.span, mode: mode))
			}
		}
	}
}
