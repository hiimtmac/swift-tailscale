// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Match RustReference/benches/transport_diagnostics.rs; construction is not timed.
// Additional consumers isolate per-header barriers without replacing old workloads.

import Benchmark
import Compatibility
import Wire
private let diagnosticInputs: UniqueArray<UInt8> = {
	var bytes = UniqueArray<UInt8>()
	bytes.reserveCapacity(1024 * 64)
	for i in 0..<1024 {
		for j in 0..<64 { bytes.append(UInt8(truncatingIfNeeded: i * 17 + j * 31)) }
		bytes[i * 64 + 12] = UInt8(5 + i % 11) << 4 | (bytes[i * 64 + 12] & 15)
	}
	return bytes
}()

@inline(never)
private func udpFieldsBatched(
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
	}
	return total
}

@inline(never)
private func tcpFieldsBatched(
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
	}
	return total
}

@inline(never)
private func barrierBatch(_ count: Int) -> Int {
	var total = 0
	for i in 0..<count {
		total += i
		blackHole(total)
	}
	return total
}

extension Runner {
	static func registerTransportDiagnosticBenchmarks() {
		let configuration = Benchmark.Configuration(
			metrics: [.wallClock, .mallocCountTotal, .mallocBytesCount],
			maxDuration: .seconds(3),
			maxIterations: 1_000_000,
			thresholds: [
				.wallClock: .init(relative: [.p50: 5]),
				.mallocCountTotal: .init(absolute: [.p50: 0]),
			]
		)
		precondition(barrierBatch(1024) == 523_776)
		precondition(udpFieldsBatched(diagnosticInputs.span, mode: 1) == 134_215_680)
		precondition(tcpFieldsBatched(diagnosticInputs.span, mode: 1) == 4_398_216_902_789)
		Benchmark("wireDiagnostic.barrier", configuration: configuration) { _ in
			blackHole(barrierBatch(identity(1024)))
		}
		Benchmark("wireDiagnostic.udpFieldsBatched", configuration: configuration) { _ in
			blackHole(udpFieldsBatched(diagnosticInputs.span, mode: identity(1)))
		}
		Benchmark("wireDiagnostic.tcpFieldsBatched", configuration: configuration) { _ in
			blackHole(tcpFieldsBatched(diagnosticInputs.span, mode: identity(1)))
		}
	}
}
