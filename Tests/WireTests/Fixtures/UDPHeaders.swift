// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// UDP inputs for the etherparse 0.19.0 UdpHeaderSlice test port.
// Upstream: Julian Schmid.
// Deterministic cases replace udp_any() property generation.

struct UDPHeaderCase: Sendable {
	let sourcePort: UInt16
	let destinationPort: UInt16
	let length: UInt16
	let checksum: UInt16

	var bytes: [UInt8] {
		[sourcePort, destinationPort, length, checksum].flatMap {
			[UInt8($0 >> 8), UInt8(truncatingIfNeeded: $0)]
		}
	}
}

let udpHeaderCases: [UDPHeaderCase] = (0..<256).map { i in
	let lengths: [UInt16] = [0, 1, 7, 8, 9, 1280, 65_535]
	return UDPHeaderCase(
		sourcePort: UInt16(i * 257),
		destinationPort: UInt16(65_535 - i * 257),
		length: lengths[i % lengths.count],
		checksum: UInt16(truncatingIfNeeded: i * 4111)
	)
}
