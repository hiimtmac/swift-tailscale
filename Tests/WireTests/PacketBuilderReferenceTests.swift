// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Tests adapted from etherparse 0.19.0 src/packet_builder.rs.

import Testing
import Wire

@Suite("etherparse::packet_builder::test")
struct PacketBuilderReferenceTests {
	@Test("ipv4", arguments: [0])
	func ipv4(kind: Int) throws {
		try compare(kind)
	}

	@Test("ipv6", arguments: [1])
	func ipv6(kind: Int) throws {
		try compare(kind)
	}

	@Test("ipv4_custom_udp", arguments: [2])
	func ipv4CustomUDP(kind: Int) throws {
		try compare(kind)
	}

	@Test("ipv6_udp", arguments: [3])
	func ipv6UDP(kind: Int) throws {
		try compare(kind)
	}

	@Test("tcp_ipv4", arguments: [4])
	func tcpIPv4(kind: Int) throws {
		try compare(kind)
	}

	@Test("tcp_ipv6", arguments: [5])
	func tcpIPv6(kind: Int) throws {
		try compare(kind)
	}

	@Test("ipv4_icmpv4", arguments: [6])
	func ipv4ICMPv4(kind: Int) throws {
		try compare(kind)
	}

	@Test("ipv6_icmpv4", arguments: [7])
	func ipv6ICMPv4(kind: Int) throws {
		try compare(kind)
	}

	@Test("ipv6_icmpv6", arguments: [8])
	func ipv6ICMPv6(kind: Int) throws {
		try compare(kind)
	}

	private func compare(_ kind: Int) throws {
		var count = 0
		for line in packetBuilderReferenceCases.split(separator: "\n") {
			let fields = line.split(separator: "|", omittingEmptySubsequences: false)
			guard Int(fields[0]) == kind else { continue }
			count += 1
			let ipBytes = try builderHex(fields[1])
			let transportBytes = try builderHex(fields[2])
			let payload = try builderHex(fields[3])
			let expected = try builderHex(fields[4])
			let ip: PacketIPHeader
			if [0, 2, 4, 6].contains(kind) {
				let view = try IPv4HeaderView(ipBytes.span)
				var header = IPv4Header(
					source: view.source,
					destination: view.destination,
					timeToLive: view.timeToLive
				)
				header.dscp = view.dscp
				header.ecn = view.ecn
				header.identification = view.identification
				header.dontFragment = view.dontFragment
				header.moreFragments = view.moreFragments
				header.fragmentOffset = view.fragmentOffset
				try header.setOptions(view.options)
				ip = .ipv4(header)
			} else {
				let view = try IPv6HeaderView(ipBytes.span)
				var header = IPv6Header(
					source: view.source,
					destination: view.destination,
					hopLimit: view.hopLimit
				)
				header.trafficClass = view.trafficClass
				header.flowLabel = view.flowLabel
				ip = .ipv6(header)
			}
			let transport: PacketTransportHeader
			switch kind {
			case 0, 1: transport = .raw(protocolNumber: 200)
			case 2, 3:
				let view = try UDPHeaderView(transportBytes.span)
				transport = .udp(sourcePort: view.sourcePort, destinationPort: view.destinationPort)
			case 4, 5:
				let view = try TCPHeaderView(transportBytes.span)
				var header = TCPHeader(
					sourcePort: view.sourcePort,
					destinationPort: view.destinationPort,
					sequenceNumber: view.sequenceNumber,
					windowSize: view.windowSize
				)
				header.acknowledgmentNumber = view.acknowledgmentNumber
				header.urgentPointer = view.urgentPointer
				header.ns = view.ns
				header.fin = view.fin
				header.syn = view.syn
				header.rst = view.rst
				header.psh = view.psh
				header.ack = view.ack
				header.urg = view.urg
				header.ece = view.ece
				header.cwr = view.cwr
				try header.setOptions(view.options)
				transport = .tcp(header)
			case 6, 7: transport = try .icmpv4(ICMPv4View(transportBytes.span).icmpType)
			default: transport = try .icmpv6(ICMPv6View(transportBytes.span).icmpType)
			}
			let builder = PacketBuilder(ip: ip, transport: transport)
			#expect(try builder.size(payloadLength: payload.count) == expected.count)
			for padding in 0..<8 {
				try withTemporaryAllocation(of: UInt8.self, capacity: expected.count + padding + 1) {
					output in
					output.append(repeating: 0xa5, count: padding)
					try builder.write(payload: payload.span, to: &output)
					#expect(output.count == padding + expected.count)
					let matches = equalBytes(output.span.extracting(padding...), expected.span)
					#expect(matches, "Rust builder case \(kind)/\(count), alignment \(padding)")
					for i in 0..<padding { #expect(output.span[i] == 0xa5) }
					// The remaining capacity is still available; no suffix byte was initialized.
					output.append(0x5a)
					#expect(output.span[padding + expected.count] == 0x5a)
					try PacketBuilderReferenceTests.checkBuiltPacket(
						output.span.extracting(padding..<(padding + expected.count)),
						payload: payload.span,
						kind: kind
					)
				}
			}
		}
		#expect(count == 256)
	}
}

func builderHex(_ text: Substring) throws -> [UInt8] {
	let chars = Array(text.utf8)
	#expect(chars.count % 2 == 0)
	return try stride(from: 0, to: chars.count, by: 2).map {
		try #require(UInt8(String(decoding: chars[$0..<($0 + 2)], as: UTF8.self), radix: 16))
	}
}

extension PacketBuilderReferenceTests {
	fileprivate static func checkBuiltPacket(
		_ bytes: Span<UInt8>,
		payload: Span<UInt8>,
		kind: Int
	) throws {
		let offset: Int
		let transportLength: Int
		if [0, 2, 4, 6].contains(kind) {
			let ip = try IPv4HeaderView(bytes)
			#expect(ip.totalLength == bytes.count)
			#expect(ip.isChecksumValid == true)
			offset = ip.headerLength
		} else {
			let ip = try IPv6HeaderView(bytes)
			#expect(ip.payloadLength == bytes.count - 40)
			offset = 40
		}
		let message = bytes.extracting(offset...)
		switch kind {
		case 0, 1: transportLength = 0
		case 2, 3:
			let udp = try UDPHeaderView(message)
			#expect(udp.length == message.count)
			let checksum =
				kind == 2
				? try udp.calculateChecksumIPv4(ip: IPv4HeaderView(bytes), payload: payload)
				: try udp.calculateChecksumIPv6(ip: IPv6HeaderView(bytes), payload: payload)
			#expect(checksum == udp.checksum)
			transportLength = 8
		case 4, 5:
			let tcp = try TCPHeaderView(message)
			let checksum =
				kind == 4
				? try tcp.calculateChecksumIPv4(ip: IPv4HeaderView(bytes), payload: payload)
				: try tcp.calculateChecksumIPv6(ip: IPv6HeaderView(bytes), payload: payload)
			#expect(checksum == tcp.checksum)
			transportLength = tcp.headerLength
		case 6, 7:
			let icmp = try ICMPv4View(message)
			#expect(icmp.isChecksumValid == true)
			transportLength = icmp.headerLength
		default:
			let icmp = try ICMPv6View(message)
			let ip = try IPv6HeaderView(bytes)
			let valid = icmp.isChecksumValid(source: ip.source, destination: ip.destination)
			#expect(valid)
			transportLength = icmp.headerLength
		}
		let matches = equalBytes(message.extracting(transportLength...), payload)
		#expect(matches)
	}
}
