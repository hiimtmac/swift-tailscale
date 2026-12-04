// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Match RustReference/benches/ipv4.rs; construction is not timed.

import Benchmark
import Compatibility
import Wire
private let ipv4Inputs: UniqueArray<UInt8> = {
	var bytes = UniqueArray<UInt8>()
	bytes.reserveCapacity(1024 * 64)
	for i in 0..<1024 {
		for j in 0..<64 { bytes.append(UInt8(truncatingIfNeeded: i * 17 + j * 31)) }
		bytes[i * 64] = i & 1 == 0 ? 0x45 : 0x4f
	}
	return bytes
}()

@inline(never)
private func ipv4Batch(
	_ input: Span<UInt8>,
	mode: Int
) -> Int {
	var total = 0
	for i in 0..<1024 {
		let count = mode == 2 ? i % 20 : 60
		let start = i * 64
		let bytes = input.extracting(start..<(start + count))
		do {
			let view = try IPv4HeaderView(bytes)
			if mode == 0 {
				total += view.headerLength
			} else {
				let source = view.source
				let destination = view.destination
				total += Int(view.version) + Int(view.ihl) + Int(view.dscp) + Int(view.ecn)
				total += Int(view.totalLength) + Int(view.identification) + Int(view.fragmentOffset)
				total += Int(view.timeToLive) + Int(view.protocolNumber) + Int(view.headerChecksum)
				total += view.dontFragment ? 1 : 0
				total += view.moreFragments ? 1 : 0
				total += view.isFragmentingPayload ? 1 : 0
				total += (try? view.payloadLength()) ?? 0
				for j in 0..<4 { total += Int(source[j]) + Int(destination[j]) }
				let options = view.options
				for j in options.indices { total += Int(options[j]) }
			}
		} catch {
			switch error {
			case .truncated(let required, let actual), .totalLengthTooSmall(let required, let actual):
				total += required + actual
			case .unexpectedVersion(let value), .invalidHeaderLength(let value):
				total += Int(value)
			}
		}
		blackHole(total)
	}
	return total
}

extension Runner {
	static func registerIPv4Benchmarks() {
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
			("validate", 0, 40_960), ("fields", 1, 142_335_488), ("truncated", 2, 30_176),
		] {
			let actual = ipv4Batch(ipv4Inputs.span, mode: mode)
			precondition(actual == expected, "IPv4 benchmark checksum: \(name) \(actual)")
			Benchmark("ipv4.\(name)", configuration: configuration) { _ in
				blackHole(ipv4Batch(ipv4Inputs.span, mode: mode))
			}
		}
	}
}
