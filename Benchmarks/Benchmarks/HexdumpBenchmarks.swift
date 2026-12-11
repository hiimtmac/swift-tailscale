// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// ts_hexdump v0.6.1 workloads.
// Keep aligned with RustReference/benches/hexdump.rs.

import Benchmark
import Bits
import Compatibility

private func makeInputs(size: Int) -> UniqueArray<UniqueArray<UInt8>> {
	var result = UniqueArray<UniqueArray<UInt8>>()
	result.reserveCapacity(64)
	for i in 0..<64 {
		var bytes = UniqueArray<UInt8>()
		bytes.reserveCapacity(size)
		for j in 0..<size { bytes.append(UInt8((i * 17 + j * 31) % 256)) }
		result.append(bytes)
	}
	return result
}

private let shortInputs = makeInputs(size: 32)
private let packetInputs = makeInputs(size: 1280)

@inline(never)
private func hexWrite(_ inputs: Span<UniqueArray<UInt8>>) -> Int {
	var total = 0
	for i in 0..<inputs.count {
		inputs[i].span.writeHex(case: .lower) { total += Int($0) }
	}
	return total
}

@inline(never)
private func dumpLines(_ inputs: Span<UniqueArray<UInt8>>) -> Int {
	var total = 0
	for i in 0..<inputs.count {
		let view = inputs[i].span
		var iterator = view.hexdump(.lower)
		while let line = iterator.next() {
			let output = line.bytes
			#if APPLE_26_SUBSTITUTES
				for index in output.indices {
					let byte = output[index]
					total += Int(byte)
				}
			#else
				for byte in output { total += Int(byte) }
			#endif
		}
	}
	return total
}

@inline(never)
private func dumpString(_ inputs: Span<UniqueArray<UInt8>>) -> Int {
	var total = 0
	for i in 0..<inputs.count {
		let text = inputs[i].span.hexdumpString(.lower)
		for byte in text.utf8 { total += Int(byte) }
	}
	return total
}

@inline(never)
private func iterFmt(_ inputs: Span<UniqueArray<UInt8>>) -> Int {
	var total = 0
	for i in 0..<inputs.count {
		let formatter = IterFmt(inputs[i].span, delimiter: ":")
		let text = formatter.string { String($0, radix: 16) }
		for byte in text.utf8 { total += Int(byte) }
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
	static func registerHexdumpBenchmarks() {
		// Independently calculated from Python ASCII formatting, not these kernels.
		let kernels: [(String, Int, Int, @Sendable (Span<UniqueArray<UInt8>>) -> Int)] = [
			("hexWrite", 287_232, 11_489_280, hexWrite),
			("dumpLines", 489_892, 19_593_280, dumpLines),
			("dumpString", 489_892, 19_593_280, dumpString),
			("iterFmt", 396_160, 15_991_168, iterFmt),
		]
		for (name, shortChecksum, packetChecksum, kernel) in kernels {
			for packet in [false, true] {
				let input = packet ? packetInputs.span : shortInputs.span
				let expected = packet ? packetChecksum : shortChecksum
				precondition(kernel(input) == expected, "hexdump checksum mismatch: \(name)")
				Benchmark("hexdump.\(packet ? "packet" : "short").\(name)", configuration: configuration) {
					_ in
					blackHole(kernel(packet ? packetInputs.span : shortInputs.span))
				}
			}
		}
	}
}
