// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Builds IP packets in caller-owned uninitialized storage without allocating.
/// Header values are snapshots; payload bytes are borrowed only during write.
@usableFromInline
package struct PacketBuilder: Sendable {
	@usableFromInline
	package var ip: PacketIPHeader
	@usableFromInline
	package var transport: PacketTransportHeader

	@inlinable
	package init(
		ip: PacketIPHeader,
		transport: PacketTransportHeader
	) {
		self.ip = ip
		self.transport = transport
	}

	/// Also validates the fields and protocol's length limit. Subtraction avoids
	/// integer overflow even for Int.max; no fabricated oversized span is needed.
	package func size(payloadLength: Int) throws(PacketBuildError) -> Int {
		let maximum: Int
		switch ip {
		case .ipv4(let header):
			try header.validate()
			maximum = 65535 - header.headerLength - transport.headerLength
		case .ipv6(let header):
			guard header.flowLabel <= 0x000f_ffff else { throw .invalidFlowLabel(header.flowLabel) }
			maximum = 65535 - transport.headerLength
		}
		guard payloadLength >= 0 && payloadLength <= maximum else {
			throw .invalidPayloadLength(actual: payloadLength, maximum: maximum)
		}
		if case .ipv4 = ip, case .icmpv6 = transport { throw .icmpv6InIPv4 }
		return ip.headerLength + transport.headerLength + payloadLength
	}

	/// Appends one complete packet. All thrown errors preserve the existing output.
	/// IPv6 jumbograms and automatic IP extension-header construction are excluded.
	package func write(
		payload: Span<UInt8>,
		to output: inout OutputSpan<UInt8>
	) throws(PacketBuildError) {
		let length = try size(payloadLength: payload.count)
		guard output.freeCapacity >= length else {
			throw .insufficientCapacity(required: length, available: output.freeCapacity)
		}
		let start = output.count
		let transportStart = start + ip.headerLength
		let ipPayloadLength = transport.headerLength + payload.count
		switch ip {
		case .ipv4(let header):
			header.write(
				payloadLength: ipPayloadLength,
				protocolNumber: transport.protocolNumber,
				to: &output
			)
			var sum = Sum16BitWords()
			sum.add(output.span.extracting(start...))
			output.setNetwork(sum.onesComplement, at: start + 10)
		case .ipv6(let header):
			header.write(
				payloadLength: ipPayloadLength,
				nextHeader: transport.protocolNumber,
				to: &output
			)
		}
		transport.write(payloadLength: payload.count, to: &output)
		if transport.headerLength != 0 {
			var sum: Sum16BitWords
			let checksumOffset: Int
			switch transport {
			case .icmpv4:
				sum = Sum16BitWords()
				checksumOffset = 2
			case .udp:
				sum = ip.pseudoHeader(protocolNumber: 17, length: ipPayloadLength)
				checksumOffset = 6
			case .tcp:
				sum = ip.pseudoHeader(protocolNumber: 6, length: ipPayloadLength)
				checksumOffset = 16
			case .icmpv6:
				sum = ip.pseudoHeader(protocolNumber: 58, length: ipPayloadLength)
				checksumOffset = 2
			case .raw: preconditionFailure("Raw packets have no transport header")
			}
			// Every header is an even byte length; independent span padding is correct.
			sum.add(output.span.extracting(transportStart...))
			sum.addPayload(payload)
			let checksum: UInt16
			if case .udp = transport {
				checksum = sum.onesComplementWithNoZero
			} else {
				checksum = sum.onesComplement
			}
			output.setNetwork(checksum, at: transportStart + checksumOffset)
		}
		output.appendBytes(payload)
	}
}

extension OutputSpan where Element == UInt8 {
	mutating func appendNetwork(_ value: UInt16) {
		append(UInt8(value >> 8))
		append(UInt8(truncatingIfNeeded: value))
	}

	mutating func appendNetwork(_ value: UInt32) {
		appendNetwork(UInt16(value >> 16))
		appendNetwork(UInt16(truncatingIfNeeded: value))
	}

	mutating func appendBytes(_ bytes: Span<UInt8>) {
		for i in bytes.indices { append(bytes[i]) }
	}

	mutating func setNetwork(
		_ value: UInt16,
		at offset: Int
	) {
		var bytes = mutableSpan
		bytes[offset] = UInt8(value >> 8)
		bytes[offset + 1] = UInt8(truncatingIfNeeded: value)
	}
}
