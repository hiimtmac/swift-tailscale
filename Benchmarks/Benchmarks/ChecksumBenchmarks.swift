// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Match RustReference/benches/checksum.rs; 256 messages per measured batch.

import Benchmark
import Compatibility
import Wire
private let checksumSource4: InlineArray<4, UInt8> = [192, 168, 1, 1]
private let checksumDestination4: InlineArray<4, UInt8> = [192, 168, 1, 2]
private let checksumSource6: InlineArray<16, UInt8> = .init(repeating: 0x11)
private let checksumDestination6: InlineArray<16, UInt8> = .init(repeating: 0x22)

private func checksumInput(
	width: Int,
	kind: String
) -> UniqueArray<UInt8> {
	var result = UniqueArray<UInt8>()
	result.reserveCapacity(256 * width)
	for i in 0..<256 {
		for j in 0..<width { result.append(UInt8(truncatingIfNeeded: i * 17 + j * 31)) }
		let start = i * width
		switch kind {
		case "ipv4":
			result[start] = 0x45
			result[start + 6] &= 0x7f
		case "udp4":
			result[start + 4] = 5
			result[start + 5] = 0
		case "tcp6": result[start + 12] = 0x50
		case "icmp4":
			result[start] = 8
			result[start + 1] = 0
		case "icmp6":
			result[start] = 128
			result[start + 1] = 0
			let checksum: UInt16
			do {
				checksum = try ICMPv6View(result.span.extracting(start..<(start + width)))
					.calculateChecksum(source: checksumSource6, destination: checksumDestination6)
			} catch {
				preconditionFailure("Invalid benchmark input")
			}
			result[start + 2] = UInt8(checksum >> 8)
			result[start + 3] = UInt8(truncatingIfNeeded: checksum)
		default: break
		}
	}
	return result
}

private let checksumRaw20 = checksumInput(width: 20, kind: "raw")
private let checksumRaw64 = checksumInput(width: 64, kind: "raw")
private let checksumRaw1280 = checksumInput(width: 1280, kind: "raw")
private let checksumRaw1501 = checksumInput(width: 1501, kind: "raw")
private let checksumIPv4 = checksumInput(width: 20, kind: "ipv4")
private let checksumUDP = checksumInput(width: 1280, kind: "udp4")
private let checksumTCP = checksumInput(width: 1280, kind: "tcp6")
private let checksumICMPv4 = checksumInput(width: 1280, kind: "icmp4")
private let checksumICMPv6 = checksumInput(width: 1280, kind: "icmp6")

@inline(never)
private func rawChecksumBatch(
	_ input: Span<UInt8>,
	width: Int
) -> Int {
	var total = 0
	for i in 0..<256 {
		var sum = Sum16BitWords()
		sum.add(input.extracting((i * width)..<((i + 1) * width)))
		total += Int(sum.onesComplement)
		blackHole(total)
	}
	return total
}

@inline(never)
private func packetChecksumBatch(
	_ input: Span<UInt8>,
	width: Int,
	kind: String
) -> Int {
	var total = 0
	for i in 0..<256 {
		let bytes = input.extracting((i * width)..<((i + 1) * width))
		let value: UInt16
		do {
			switch kind {
			case "ipv4": value = try IPv4HeaderView(bytes).calculateChecksum()
			case "udp4":
				value = try UDPHeaderView(bytes).calculateChecksumIPv4(
					source: checksumSource4,
					destination: checksumDestination4,
					payload: bytes.extracting(8...)
				)
			case "tcp6":
				value = try TCPHeaderView(bytes).calculateChecksumIPv6(
					source: checksumSource6,
					destination: checksumDestination6,
					payload: bytes.extracting(20...)
				)
			case "icmp4": value = try ICMPv4View(bytes).calculateChecksum()
			case "icmp6":
				value =
					try ICMPv6View(bytes).isChecksumValid(
						source: checksumSource6,
						destination: checksumDestination6
					) ? 1 : 0
			default: preconditionFailure("Unexpected benchmark kind")
			}
		} catch {
			preconditionFailure("Invalid benchmark input")
		}
		total += Int(value)
		blackHole(total)
	}
	return total
}

extension Runner {
	static func registerChecksumBenchmarks() {
		let configuration = Benchmark.Configuration(
			metrics: [.wallClock, .mallocCountTotal, .mallocBytesCount],
			maxDuration: .seconds(3),
			maxIterations: 1_000_000,
			thresholds: [
				.wallClock: .init(relative: [.p50: 5]),
				.mallocCountTotal: .init(absolute: [.p50: 0]),
			]
		)
		for (width, expected) in [
			(20, 8_388_480), (64, 8_388_480), (1280, 8_388_480), (1501, 8_421_120),
		] {
			let actual: Int
			switch width {
			case 20: actual = rawChecksumBatch(checksumRaw20.span, width: width)
			case 64: actual = rawChecksumBatch(checksumRaw64.span, width: width)
			case 1280: actual = rawChecksumBatch(checksumRaw1280.span, width: width)
			default: actual = rawChecksumBatch(checksumRaw1501.span, width: width)
			}
			precondition(actual == expected, "checksum.raw\(width): \(actual)")
			Benchmark("checksum.raw\(width)", configuration: configuration) { _ in
				switch width {
				case 20: blackHole(rawChecksumBatch(checksumRaw20.span, width: width))
				case 64: blackHole(rawChecksumBatch(checksumRaw64.span, width: width))
				case 1280: blackHole(rawChecksumBatch(checksumRaw1280.span, width: width))
				default: blackHole(rawChecksumBatch(checksumRaw1501.span, width: width))
				}
			}
		}
		for (kind, expected) in [
			("ipv4", 8_552_440), ("udp4", 8_362_483), ("tcp6", 8_314_898), ("icmp4", 8_388_472),
			("icmp6", 256),
		] {
			let width = kind == "ipv4" ? 20 : 1280
			let actual: Int
			switch kind {
			case "ipv4": actual = packetChecksumBatch(checksumIPv4.span, width: width, kind: kind)
			case "udp4": actual = packetChecksumBatch(checksumUDP.span, width: width, kind: kind)
			case "tcp6": actual = packetChecksumBatch(checksumTCP.span, width: width, kind: kind)
			case "icmp4": actual = packetChecksumBatch(checksumICMPv4.span, width: width, kind: kind)
			default: actual = packetChecksumBatch(checksumICMPv6.span, width: width, kind: kind)
			}
			precondition(actual == expected, "checksum.\(kind): \(actual)")
			Benchmark("checksum.\(kind)", configuration: configuration) { _ in
				switch kind {
				case "ipv4": blackHole(packetChecksumBatch(checksumIPv4.span, width: width, kind: kind))
				case "udp4": blackHole(packetChecksumBatch(checksumUDP.span, width: width, kind: kind))
				case "tcp6": blackHole(packetChecksumBatch(checksumTCP.span, width: width, kind: kind))
				case "icmp4": blackHole(packetChecksumBatch(checksumICMPv4.span, width: width, kind: kind))
				default: blackHole(packetChecksumBatch(checksumICMPv6.span, width: width, kind: kind))
				}
			}
		}
	}
}
