// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Match RustReference/benches/transport.rs; construction is not timed.

import Benchmark
import Compatibility
import Wire
private let transportInputs: UniqueArray<UInt8> = {
	var bytes = UniqueArray<UInt8>()
	bytes.reserveCapacity(1024 * 64)
	for i in 0..<1024 {
		for j in 0..<64 { bytes.append(UInt8(truncatingIfNeeded: i * 17 + j * 31)) }
		bytes[i * 64 + 12] = UInt8(5 + i % 11) << 4 | (bytes[i * 64 + 12] & 15)
	}
	return bytes
}()

@inline(never)
private func udpBatch(
	_ input: Span<UInt8>,
	mode: Int
) -> Int {
	var total = 0
	for i in 0..<1024 {
		let count = mode == 2 ? i % 8 : 64
		let start = i * 64
		do {
			let view = try UDPHeaderView(input.extracting(start..<(start + count)))
			if mode == 0 {
				total += view.headerLength
			} else {
				total += Int(view.sourcePort) + Int(view.destinationPort)
				total += Int(view.length) + Int(view.checksum)
			}
		} catch {
			switch error {
			case .truncated(let required, let actual): total += required + actual
			}
		}
		blackHole(total)
	}
	return total
}

@inline(never)
private func tcpBatch(
	_ input: Span<UInt8>,
	mode: Int
) -> Int {
	var total = 0
	for i in 0..<1024 {
		let count = mode == 2 ? i % 20 : 64
		let start = i * 64
		do {
			let view = try TCPHeaderView(input.extracting(start..<(start + count)))
			if mode == 0 {
				total += view.headerLength
			} else {
				total += Int(view.sourcePort) + Int(view.destinationPort)
				total += Int(view.sequenceNumber) + Int(view.acknowledgmentNumber)
				total += Int(view.dataOffset)
				total += view.ns ? 1 : 0
				total += view.fin ? 1 : 0
				total += view.syn ? 1 : 0
				total += view.rst ? 1 : 0
				total += view.psh ? 1 : 0
				total += view.ack ? 1 : 0
				total += view.urg ? 1 : 0
				total += view.ece ? 1 : 0
				total += view.cwr ? 1 : 0
				total += Int(view.windowSize) + Int(view.checksum) + Int(view.urgentPointer)
				let options = view.options
				for j in options.indices { total += Int(options[j]) }
			}
		} catch {
			switch error {
			case .truncated(let required, let actual): total += required + actual
			case .dataOffsetTooSmall(let offset): total += Int(offset)
			}
		}
		blackHole(total)
	}
	return total
}

extension Runner {
	static func registerTransportHeaderBenchmarks() {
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
			("validate", 0, 8192), ("fields", 1, 134_215_680), ("truncated", 2, 11_776),
		] {
			let actual = udpBatch(transportInputs.span, mode: mode)
			precondition(actual == expected, "UDP benchmark checksum: \(name) \(actual)")
			Benchmark("udp.\(name)", configuration: configuration) { _ in
				blackHole(udpBatch(transportInputs.span, mode: mode))
			}
		}
		for (name, mode, expected) in [
			("validate", 0, 40_940), ("fields", 1, 4_398_216_902_789), ("truncated", 2, 30_176),
		] {
			let actual = tcpBatch(transportInputs.span, mode: mode)
			precondition(actual == expected, "TCP benchmark checksum: \(name) \(actual)")
			Benchmark("tcp.\(name)", configuration: configuration) { _ in
				blackHole(tcpBatch(transportInputs.span, mode: mode))
			}
		}
	}
}
