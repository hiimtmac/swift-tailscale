// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
import Compatibility
import Tunnel
import Wire

/// Owned fields and offsets. Borrowed packet views remain inside synchronous calls.
struct StackIPHeader {
	var source: IPAddress
	var destination: IPAddress
	var protocolNumber: UInt8
	var hopLimit: UInt8
	var payloadRange: Range<Int>
	var identification: UInt16 = 0
	var fragmentOffset: Int = 0
	var moreFragments = false

	var ipv4: Bool { source.isIPv4 }
	var headerLength: Int { ipv4 ? 20 : 40 }

	init?(
		_ bytes: Span<UInt8>,
		verifyChecksum: Bool = true
	) {
		guard !bytes.isEmpty else { return nil }
		if bytes[0] >> 4 == 4 {
			guard let header = try? IPv4HeaderView(bytes),
				Int(header.totalLength) >= header.headerLength,
				Int(header.totalLength) <= bytes.count,
				!verifyChecksum || header.isChecksumValid
			else { return nil }
			source = .v4(header.source)
			destination = .v4(header.destination)
			protocolNumber = header.protocolNumber
			hopLimit = header.timeToLive
			payloadRange = header.headerLength..<Int(header.totalLength)
			identification = header.identification
			fragmentOffset = Int(header.fragmentOffset) * 8
			moreFragments = header.moreFragments
		} else {
			guard let header = try? IPv6HeaderView(bytes),
				Int(header.payloadLength) <= bytes.count - 40
			else { return nil }
			source = .v6(header.source)
			destination = .v6(header.destination)
			protocolNumber = header.nextHeader
			hopLimit = header.hopLimit
			payloadRange = 40..<(40 + Int(header.payloadLength))
		}
	}

	init(
		source: IPAddress,
		destination: IPAddress,
		protocolNumber: UInt8,
		hopLimit: UInt8 = 64
	) {
		self.source = source
		self.destination = destination
		self.protocolNumber = protocolNumber
		self.hopLimit = hopLimit
		payloadRange = 0..<0
	}

	/// Re-emit the representation, dropping IP options/traffic class/fragment fields,
	/// as smoltcp does when delivering raw traffic or quoting an offending header.
	private var packetHeader: PacketIPHeader {
		switch (source, destination) {
		case (.v4(let source), .v4(let destination)):
			.ipv4(IPv4Header(source: source, destination: destination, timeToLive: hopLimit))
		case (.v6(let source), .v6(let destination)):
			.ipv6(IPv6Header(source: source, destination: destination, hopLimit: hopLimit))
		default: preconditionFailure("IP address families must match")
		}
	}

	/// One unfragmented UDP datagram, written directly into its packet. The caller
	/// keeps the total within the MTU and 65,535 bytes.
	func udpPacket(
		sourcePort: UInt16,
		destinationPort: UInt16,
		payload: Span<UInt8>
	) -> Packet {
		let builder = PacketBuilder(
			ip: packetHeader,
			transport: .udp(sourcePort: sourcePort, destinationPort: destinationPort)
		)
		do {
			return try Packet(count: builder.size(payloadLength: payload.count)) {
				output throws(PacketBuildError) in
				try builder.write(payload: payload, to: &output)
			}
		} catch {
			preconditionFailure("Validated UDP datagram has an invalid length")
		}
	}

	func encode(
		_ payload: Span<UInt8>,
		claimedPayloadLength: Int? = nil
	) -> UniqueArray<UInt8> {
		let builder = PacketBuilder(ip: packetHeader, transport: .raw(protocolNumber: protocolNumber))
		var bytes = UniqueArray<UInt8>(capacity: headerLength + payload.count)
		// The reference permits an oversized reassembly and narrows the emitted
		// length field. Preserve that behavior without a trapping integer conversion.
		let prefixLength = min(payload.count, ipv4 ? 65515 : 65535)
		do {
			try bytes.edit { try builder.write(payload: payload.extracting(..<prefixLength), to: &$0) }
		} catch {
			preconditionFailure("Validated IP packet has an invalid length")
		}
		bytes.append(copying: payload.extracting(prefixLength...))
		let claim = claimedPayloadLength ?? (prefixLength < payload.count ? payload.count : nil)
		if let claimedPayloadLength = claim {
			let length = UInt16(truncatingIfNeeded: claimedPayloadLength + (ipv4 ? 20 : 0))
			let offset = ipv4 ? 2 : 4
			bytes[offset] = UInt8(length >> 8)
			bytes[offset + 1] = UInt8(truncatingIfNeeded: length)
			if ipv4 {
				bytes[10] = 0
				bytes[11] = 0
				var sum = Sum16BitWords()
				sum.add(bytes.span.extracting(..<20))
				bytes[10] = UInt8(sum.onesComplement >> 8)
				bytes[11] = UInt8(truncatingIfNeeded: sum.onesComplement)
			}
		}
		return bytes
	}

	func transportChecksum(
		_ payload: Span<UInt8>,
		protocolNumber: UInt8
	) -> UInt16 {
		var sum = Sum16BitWords()
		switch source {
		case .v4(let bytes): sum.add(bytes.span)
		case .v6(let bytes): sum.add(bytes.span)
		}
		switch destination {
		case .v4(let bytes): sum.add(bytes.span)
		case .v6(let bytes): sum.add(bytes.span)
		}
		// IPv6 pseudo-header layout; for IPv4 lengths below 2^16 it sums the same.
		let length = UInt32(payload.count)
		let suffix: InlineArray<8, UInt8> = [
			UInt8(length >> 24), UInt8(truncatingIfNeeded: length >> 16),
			UInt8(truncatingIfNeeded: length >> 8), UInt8(truncatingIfNeeded: length),
			0, 0, 0, protocolNumber,
		]
		sum.add(suffix.span)
		sum.addPayload(payload)
		return sum.onesComplement
	}
}
