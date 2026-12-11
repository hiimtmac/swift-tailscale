// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

@usableFromInline
package enum PacketTransportHeader: Sendable {
	/// A base IP packet with uninterpreted payload (including extension headers).
	case raw(protocolNumber: UInt8)
	case udp(sourcePort: UInt16, destinationPort: UInt16)
	case tcp(TCPHeader)
	case icmpv4(ICMPv4Type)
	case icmpv6(ICMPv6Type)

	var protocolNumber: UInt8 {
		switch self {
		case .raw(let number): number
		case .udp: 17
		case .tcp: 6
		case .icmpv4: 1
		case .icmpv6: 58
		}
	}

	var headerLength: Int {
		switch self {
		case .raw: 0
		case .udp, .icmpv6: 8
		case .tcp(let header): header.headerLength
		case .icmpv4(let type):
			switch type {
			case .timestampRequest, .timestampReply: 20
			default: 8
			}
		}
	}

	func write(
		payloadLength: Int,
		to output: inout OutputSpan<UInt8>
	) {
		switch self {
		case .raw: break
		case .udp(let source, let destination):
			output.appendNetwork(source)
			output.appendNetwork(destination)
			output.appendNetwork(UInt16(8 + payloadLength))
			output.appendNetwork(UInt16(0))
		case .tcp(let header): header.write(to: &output)
		case .icmpv4(let type): type.write(to: &output)
		case .icmpv6(let type): type.write(to: &output)
		}
	}
}
