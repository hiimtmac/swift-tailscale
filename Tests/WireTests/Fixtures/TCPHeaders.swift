// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// TCP inputs for the etherparse 0.19.0 TcpHeaderSlice test port.
// Upstream: Julian Schmid.
// Deterministic cases replace tcp_any() property generation.

struct TCPHeaderCase: Sendable {
	let sourcePort: UInt16
	let destinationPort: UInt16
	let sequenceNumber: UInt32
	let acknowledgmentNumber: UInt32
	// NS in bit 8, followed by CWR, ECE, URG, ACK, PSH, RST, SYN, FIN.
	let flags: UInt16
	let windowSize: UInt16
	let checksum: UInt16
	let urgentPointer: UInt16
	let options: [UInt8]

	var bytes: [UInt8] {
		var result = [UInt8]()
		for word in [sourcePort, destinationPort] { append(word, to: &result) }
		for word in [sequenceNumber, acknowledgmentNumber] {
			append(UInt16(word >> 16), to: &result)
			append(UInt16(truncatingIfNeeded: word), to: &result)
		}
		result.append(UInt8(5 + options.count / 4) << 4 | UInt8(flags >> 8))
		result.append(UInt8(truncatingIfNeeded: flags))
		for word in [windowSize, checksum, urgentPointer] { append(word, to: &result) }
		result += options
		return result
	}

	private func append(
		_ word: UInt16,
		to bytes: inout [UInt8]
	) {
		bytes += [UInt8(word >> 8), UInt8(truncatingIfNeeded: word)]
	}
}

let tcpHeaderCases: [TCPHeaderCase] = (0..<512).map { i in
	let numbers: [UInt32] = [
		0, 1, 0xffff, 0x10000, 0x8000_0000, .max, UInt32(truncatingIfNeeded: i * 16_843_009),
	]
	return TCPHeaderCase(
		sourcePort: UInt16(truncatingIfNeeded: i * 257),
		destinationPort: UInt16(truncatingIfNeeded: 65_535 - i * 127),
		sequenceNumber: numbers[i % numbers.count],
		acknowledgmentNumber: numbers[(i + 3) % numbers.count],
		flags: UInt16(i),
		windowSize: UInt16(truncatingIfNeeded: i * 4111),
		checksum: UInt16(truncatingIfNeeded: i * 8191),
		urgentPointer: UInt16(truncatingIfNeeded: i * 1021),
		options: (0..<(i % 11 * 4)).map { UInt8(truncatingIfNeeded: i + $0 * 31) }
	)
}
