// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

@usableFromInline
package enum PacketIPHeader: Sendable {
	case ipv4(IPv4Header)
	case ipv6(IPv6Header)

	var headerLength: Int {
		switch self {
		case .ipv4(let header): header.headerLength
		case .ipv6: 40
		}
	}

	func pseudoHeader(
		protocolNumber: UInt8,
		length: Int
	) -> Sum16BitWords {
		switch self {
		case .ipv4(let header):
			.pseudoHeaderIPv4(
				source: header.source,
				destination: header.destination,
				protocolNumber: protocolNumber,
				length: UInt16(length)
			)
		case .ipv6(let header):
			.pseudoHeaderIPv6(
				source: header.source,
				destination: header.destination,
				nextHeader: protocolNumber,
				length: UInt32(length)
			)
		}
	}
}
