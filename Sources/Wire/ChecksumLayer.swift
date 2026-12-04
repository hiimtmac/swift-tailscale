// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package enum ChecksumLayer: Sendable {
	case udpIPv4, udpIPv6, tcpIPv4, tcpIPv6

	/// Validate without adding first, so even UInt64.max cannot overflow.
	/// UInt64 also lets 32-bit targets test the IPv6 limit without a huge buffer.
	package func checkedLength(
		payloadLength: UInt64,
		headerLength: UInt64
	) throws(ChecksumError) -> UInt32 {
		let maximum: UInt64
		switch self {
		case .udpIPv4, .tcpIPv4: maximum = UInt64(UInt16.max)
		case .udpIPv6, .tcpIPv6: maximum = UInt64(UInt32.max)
		}
		precondition(headerLength <= maximum)
		let allowed = maximum - headerLength
		guard payloadLength <= allowed else {
			throw .payloadTooLong(actual: payloadLength, maxAllowed: allowed, layer: self)
		}
		return UInt32(headerLength + payloadLength)
	}
}
