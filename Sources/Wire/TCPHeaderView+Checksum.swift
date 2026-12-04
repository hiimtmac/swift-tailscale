// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

extension TCPHeaderView {
	package func calculateChecksumIPv4(
		ip: borrowing IPv4HeaderView,
		payload: Span<UInt8>
	) throws(ChecksumError) -> UInt16 {
		try calculateChecksumIPv4(source: ip.source, destination: ip.destination, payload: payload)
	}

	/// Uses the actual header and supplied payload length, like the reference.
	/// The stored checksum is ignored. Does not validate a complete IP packet.
	package func calculateChecksumIPv4(
		source: InlineArray<4, UInt8>,
		destination: InlineArray<4, UInt8>,
		payload: Span<UInt8>
	) throws(ChecksumError) -> UInt16 {
		let length = try ChecksumLayer.tcpIPv4.checkedLength(
			payloadLength: UInt64(payload.count),
			headerLength: UInt64(headerLength)
		)
		let sum = Sum16BitWords.pseudoHeaderIPv4(
			source: source,
			destination: destination,
			protocolNumber: 6,
			length: UInt16(length)
		)
		return checksum(after: sum, payload: payload)
	}

	package func calculateChecksumIPv6(
		ip: borrowing IPv6HeaderView,
		payload: Span<UInt8>
	) throws(ChecksumError) -> UInt16 {
		try calculateChecksumIPv6(source: ip.source, destination: ip.destination, payload: payload)
	}

	/// Uses the actual header and supplied payload length, like the reference.
	/// The stored checksum is ignored. Does not validate a complete IP packet.
	package func calculateChecksumIPv6(
		source: InlineArray<16, UInt8>,
		destination: InlineArray<16, UInt8>,
		payload: Span<UInt8>
	) throws(ChecksumError) -> UInt16 {
		let length = try ChecksumLayer.tcpIPv6.checkedLength(
			payloadLength: UInt64(payload.count),
			headerLength: UInt64(headerLength)
		)
		let sum = Sum16BitWords.pseudoHeaderIPv6(
			source: source,
			destination: destination,
			nextHeader: 6,
			length: UInt32(length)
		)
		return checksum(after: sum, payload: payload)
	}

	private func checksum(
		after pseudoHeader: Sum16BitWords,
		payload: Span<UInt8>
	) -> UInt16 {
		var sum = pseudoHeader
		let header = bytes
		sum.add(header.extracting(..<16))
		sum.add(header.extracting(18...))
		sum.addPayload(payload)
		return sum.onesComplement
	}
}
