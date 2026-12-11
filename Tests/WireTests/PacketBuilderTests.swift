// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Tests adapted from etherparse 0.19.0 src/packet_builder.rs.

import Testing
import Wire

@Suite("etherparse::packet_builder::test")
struct PacketBuilderTests {
	@Test("ipv4_udp")
	func ipv4UDP() throws {
		let builder = PacketBuilder(
			ip: .ipv4(
				IPv4Header(source: [13, 14, 15, 16], destination: [17, 18, 19, 20], timeToLive: 21)
			),
			transport: .udp(sourcePort: 22, destinationPort: 23)
		)
		let payload: InlineArray<4, UInt8> = [24, 25, 26, 27]
		try withTemporaryAllocation(of: UInt8.self, capacity: 32) { output in
			try builder.write(payload: payload.span, to: &output)
			#expect(output.count == 32)
			let ip = try IPv4HeaderView(output.span)
			#expect(ip.totalLength == 32)
			#expect(ip.timeToLive == 21)
			#expect(ip.protocolNumber == 17)
			#expect(ip.dontFragment == true)
			#expect(ip.isChecksumValid == true)
			let udp = try UDPHeaderView(output.span.extracting(20...))
			#expect(udp.sourcePort == 22)
			#expect(udp.destinationPort == 23)
			#expect(udp.length == 12)
			#expect(try udp.checksum == (udp.calculateChecksumIPv4(ip: ip, payload: payload.span)))
			let matches = equalBytes(output.span.extracting(28...), payload.span)
			#expect(matches)
		}
	}

	@Test("ipv6_udp")
	func ipv6UDP() throws {
		let source: InlineArray<16, UInt8> = [
			11, 12, 13, 14, 15, 16, 17, 18, 19, 10, 21, 22, 23, 24, 25, 26,
		]
		let destination: InlineArray<16, UInt8> = [
			31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46,
		]
		let builder = PacketBuilder(
			ip: .ipv6(IPv6Header(source: source, destination: destination, hopLimit: 47)),
			transport: .udp(sourcePort: 22, destinationPort: 23)
		)
		let payload: InlineArray<4, UInt8> = [24, 25, 26, 27]
		try withTemporaryAllocation(of: UInt8.self, capacity: 52) { output in
			try builder.write(payload: payload.span, to: &output)
			#expect(output.count == 52)
			let ip = try IPv6HeaderView(output.span)
			#expect(ip.payloadLength == 12)
			#expect(ip.hopLimit == 47)
			#expect(ip.nextHeader == 17)
			let udp = try UDPHeaderView(output.span.extracting(40...))
			#expect(udp.sourcePort == 22)
			#expect(udp.destinationPort == 23)
			#expect(udp.length == 12)
			#expect(try udp.checksum == (udp.calculateChecksumIPv6(ip: ip, payload: payload.span)))
			let matches = equalBytes(output.span.extracting(48...), payload.span)
			#expect(matches)
		}
	}
}

extension PacketBuilderTests {
	@Test("eth_ipv4_tcp_header")
	func customTCP() throws {
		var tcp = TCPHeader(sourcePort: 1234, destinationPort: 2345, sequenceNumber: 3456)
		tcp.acknowledgmentNumber = 4567
		let builder = PacketBuilder(
			ip: .ipv4(
				IPv4Header(source: [13, 14, 15, 16], destination: [17, 18, 19, 20], timeToLive: 21)
			),
			transport: .tcp(tcp)
		)
		try withTemporaryAllocation(of: UInt8.self, capacity: 40) { output in
			try builder.write(payload: Span(), to: &output)
			let view = try TCPHeaderView(output.span.extracting(20...))
			#expect(view.sourcePort == 1234)
			#expect(view.destinationPort == 2345)
			#expect(view.sequenceNumber == 3456)
			#expect(view.acknowledgmentNumber == 4567)
			#expect(view.ack == false)
			#expect(
				try view.checksum
					== (view.calculateChecksumIPv4(ip: IPv4HeaderView(output.span), payload: Span()))
			)
		}
	}

	@Test("eth_ipv4_tcp_options")
	func tcpOptions() throws {
		var tcp = TCPHeader(sourcePort: 1, destinationPort: 2, sequenceNumber: 3, windowSize: 4)
		// Upstream MaximumSegmentSize(1234), Noop; semantic option decoding is 10.6.
		let options: InlineArray<5, UInt8> = [2, 4, 4, 210, 1]
		try tcp.setOptions(options.span)
		let builder = PacketBuilder(
			ip: .ipv4(
				IPv4Header(source: [13, 14, 15, 16], destination: [17, 18, 19, 20], timeToLive: 21)
			),
			transport: .tcp(tcp)
		)
		try withTemporaryAllocation(of: UInt8.self, capacity: 48) { output in
			try builder.write(payload: Span(), to: &output)
			let view = try TCPHeaderView(output.span.extracting(20...))
			#expect(view.headerLength == 28)
			let actual = view.options
			for i in 0..<8 { #expect(actual[i] == (i < 5 ? options[i] : 0)) }
		}
	}

	@Test("ipv4 / ipv6: exact upstream authentication-header payload")
	func rawAuth() throws {
		// IpAuthHeader::new(200, 1, 2, &[3,4,5,6]); the raw IP entry point
		// accepts the caller's extension bytes without constructing/traversing them.
		let auth: [UInt8] = [200, 2, 0, 0, 0, 0, 0, 1, 0, 0, 0, 2, 3, 4, 5, 6]
		let source6: InlineArray<16, UInt8> = [
			11, 12, 13, 14, 15, 16, 17, 18, 19, 10, 21, 22, 23, 24, 25, 26,
		]
		let destination6: InlineArray<16, UInt8> = [
			31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46,
		]
		for version in [4, 6] {
			let payload = auth + (version == 4 ? [22, 23, 24, 25] : [48, 49, 50, 51])
			let ip: PacketIPHeader =
				version == 4
				? .ipv4(
					IPv4Header(source: [13, 14, 15, 16], destination: [17, 18, 19, 20], timeToLive: 21)
				)
				: .ipv6(IPv6Header(source: source6, destination: destination6, hopLimit: 47))
			let builder = PacketBuilder(ip: ip, transport: .raw(protocolNumber: 51))
			try withTemporaryAllocation(of: UInt8.self, capacity: 60) { output in
				try builder.write(payload: payload.span, to: &output)
				let offset: Int
				if version == 4 {
					let header = try IPv4HeaderView(output.span)
					#expect(header.protocolNumber == 51)
					#expect(header.totalLength == 40)
					#expect(header.isChecksumValid == true)
					offset = 20
				} else {
					let header = try IPv6HeaderView(output.span)
					#expect(header.nextHeader == 51)
					#expect(header.payloadLength == 20)
					offset = 40
				}
				let equal = equalBytes(output.span.extracting(offset...), payload.span)
				#expect(equal)
			}
		}
	}
}

extension PacketBuilderTests {
	@Test("size")
	func size() throws {
		let ip4 = PacketIPHeader.ipv4(
			IPv4Header(source: [13, 14, 15, 16], destination: [17, 18, 19, 20], timeToLive: 21)
		)
		let ip6 = PacketIPHeader.ipv6(
			IPv6Header(
				source: [11, 12, 13, 14, 15, 16, 17, 18, 19, 10, 21, 22, 23, 24, 25, 26],
				destination: [31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46],
				hopLimit: 47
			)
		)
		// Preserve upstream payload 123 and UDP 22/23; omit link-layer envelopes.
		#expect(
			try PacketBuilder(ip: ip4, transport: .udp(sourcePort: 22, destinationPort: 23)).size(
				payloadLength: 123
			) == 151
		)
		#expect(
			try PacketBuilder(ip: ip6, transport: .udp(sourcePort: 22, destinationPort: 23)).size(
				payloadLength: 123
			) == 171
		)
	}

	@Test("size_tcp")
	func sizeTCP() throws {
		for count in 0...40 {
			var tcp = TCPHeader(sourcePort: 1, destinationPort: 2, sequenceNumber: 3, windowSize: 4)
			let options = Array(repeating: UInt8(1), count: count)
			try tcp.setOptions(options.span)
			let builder = PacketBuilder(
				ip: .ipv4(
					IPv4Header(source: [13, 14, 15, 16], destination: [17, 18, 19, 20], timeToLive: 21)
				),
				transport: .tcp(tcp)
			)
			#expect(try builder.size(payloadLength: 123) == 20 + 20 + (count + 3) / 4 * 4 + 123)
		}
	}

	@Test("ipv4_icmpv6")
	func ipv4ICMPv6() {
		let types: [ICMPv6Type] = [
			.unknown(type: 200, code: 201, bytes5to8: [1, 2, 3, 4]),
			.echoRequest(.init(id: 123, sequence: 456)), .echoReply(.init(id: 123, sequence: 456)),
			.packetTooBig(mtu: 1280),
		]
		for type in types {
			let builder = PacketBuilder(
				ip: .ipv4(
					IPv4Header(source: [13, 14, 15, 16], destination: [17, 18, 19, 20], timeToLive: 21)
				),
				transport: .icmpv6(type)
			)
			withTemporaryAllocation(of: UInt8.self, capacity: 100) { output in
				do throws(PacketBuildError) {
					try builder.write(payload: Span(), to: &output)
					Issue.record("Accepted ICMPv6 in IPv4")
				} catch {
					#expect(error == .icmpv6InIPv4)
				}
				#expect(output.count == 0)
			}
		}
	}
}
