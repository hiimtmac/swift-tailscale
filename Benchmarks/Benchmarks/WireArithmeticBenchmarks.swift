// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Diagnostic copies of the original IPv4/IPv6/TCP workloads. Only the result
// accumulator uses wrapping arithmetic, matching Rust's release usize sums.
// These fixed 1,024-input sums fit Int on this 64-bit benchmark host. Packet
// parsing, per-header barriers, expected sums, and original guards are unchanged.

import Benchmark
import Compatibility
import Wire
private let ipv4ArithmeticInputs: UniqueArray<UInt8> = {
	var bytes = UniqueArray<UInt8>()
	bytes.reserveCapacity(1024 * 64)
	for i in 0..<1024 {
		for j in 0..<64 { bytes.append(UInt8(truncatingIfNeeded: i * 17 + j * 31)) }
		bytes[i * 64] = i & 1 == 0 ? 0x45 : 0x4f
	}
	return bytes
}()

@inline(never)
private func ipv4ArithmeticBatch(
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
				total &+= view.headerLength
			} else {
				let source = view.source
				let destination = view.destination
				total &+= Int(view.version) + Int(view.ihl) + Int(view.dscp) + Int(view.ecn)
				total &+= Int(view.totalLength) + Int(view.identification) + Int(view.fragmentOffset)
				total &+= Int(view.timeToLive) + Int(view.protocolNumber) + Int(view.headerChecksum)
				total &+= view.dontFragment ? 1 : 0
				total &+= view.moreFragments ? 1 : 0
				total &+= view.isFragmentingPayload ? 1 : 0
				total &+= (try? view.payloadLength()) ?? 0
				for j in 0..<4 { total &+= Int(source[j]) + Int(destination[j]) }
				let options = view.options
				for j in options.indices { total &+= Int(options[j]) }
			}
		} catch {
			switch error {
			case .truncated(let required, let actual), .totalLengthTooSmall(let required, let actual):
				total &+= required + actual
			case .unexpectedVersion(let value), .invalidHeaderLength(let value):
				total &+= Int(value)
			}
		}
		blackHole(total)
	}
	return total
}

private let ipv6ArithmeticInputs: UniqueArray<UInt8> = {
	var bytes = UniqueArray<UInt8>()
	bytes.reserveCapacity(1024 * 64)
	for i in 0..<1024 {
		for j in 0..<64 { bytes.append(UInt8(truncatingIfNeeded: i * 17 + j * 31)) }
		bytes[i * 64] = 0x60 | (bytes[i * 64] & 15)
	}
	return bytes
}()

@inline(never)
private func ipv6ArithmeticBatch(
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
				total &+= view.headerLength
			} else {
				let source = view.source
				let destination = view.destination
				total &+= Int(view.version) + Int(view.trafficClass) + Int(view.dscp) + Int(view.ecn)
				total &+= Int(view.flowLabel) + Int(view.payloadLength)
				total &+= Int(view.nextHeader) + Int(view.hopLimit)
				let sourceBytes = source.span
				let destinationBytes = destination.span
				for j in 0..<16 { total &+= Int(sourceBytes[j]) + Int(destinationBytes[j]) }
			}
		} catch {
			switch error {
			case .truncated(let required, let actual): total &+= required + actual
			case .unexpectedVersion(let version): total &+= Int(version)
			}
		}
		blackHole(total)
	}
	return total
}

private let tcpArithmeticInputs: UniqueArray<UInt8> = {
	var bytes = UniqueArray<UInt8>()
	bytes.reserveCapacity(1024 * 64)
	for i in 0..<1024 {
		for j in 0..<64 { bytes.append(UInt8(truncatingIfNeeded: i * 17 + j * 31)) }
		bytes[i * 64 + 12] = UInt8(5 + i % 11) << 4 | (bytes[i * 64 + 12] & 15)
	}
	return bytes
}()

@inline(never)
private func tcpArithmeticBatch(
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
				total &+= view.headerLength
			} else {
				total &+= Int(view.sourcePort) + Int(view.destinationPort)
				total &+= Int(view.sequenceNumber) + Int(view.acknowledgmentNumber)
				total &+= Int(view.dataOffset)
				total &+= view.ns ? 1 : 0
				total &+= view.fin ? 1 : 0
				total &+= view.syn ? 1 : 0
				total &+= view.rst ? 1 : 0
				total &+= view.psh ? 1 : 0
				total &+= view.ack ? 1 : 0
				total &+= view.urg ? 1 : 0
				total &+= view.ece ? 1 : 0
				total &+= view.cwr ? 1 : 0
				total &+= Int(view.windowSize) + Int(view.checksum) + Int(view.urgentPointer)
				let options = view.options
				for j in options.indices { total &+= Int(options[j]) }
			}
		} catch {
			switch error {
			case .truncated(let required, let actual): total &+= required + actual
			case .dataOffsetTooSmall(let offset): total &+= Int(offset)
			}
		}
		blackHole(total)
	}
	return total
}

extension Runner {
	static func registerWireArithmeticBenchmarks() {
		let configuration = Benchmark.Configuration(
			metrics: [.wallClock, .mallocCountTotal, .mallocBytesCount],
			maxDuration: .seconds(3),
			maxIterations: 1_000_000,
			thresholds: [
				.wallClock: .init(relative: [.p50: 5]),
				.mallocCountTotal: .init(absolute: [.p50: 0]),
			]
		)
		precondition(ipv4ArithmeticBatch(ipv4ArithmeticInputs.span, mode: 1) == 142_335_488)
		Benchmark("wireArithmetic.ipv4Fields", configuration: configuration) { _ in
			blackHole(ipv4ArithmeticBatch(ipv4ArithmeticInputs.span, mode: identity(1)))
		}
		precondition(ipv6ArithmeticBatch(ipv6ArithmeticInputs.span, mode: 1) == 575_033_856)
		Benchmark("wireArithmetic.ipv6Fields", configuration: configuration) { _ in
			blackHole(ipv6ArithmeticBatch(ipv6ArithmeticInputs.span, mode: identity(1)))
		}
		precondition(tcpArithmeticBatch(tcpArithmeticInputs.span, mode: 1) == 4_398_216_902_789)
		Benchmark("wireArithmetic.tcpFields", configuration: configuration) { _ in
			blackHole(tcpArithmeticBatch(tcpArithmeticInputs.span, mode: identity(1)))
		}
	}
}
