// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Compatibility
import Testing
import Wire

@Suite("Packet builder Swift storage and boundaries")
struct PacketBuilderSwiftTests {
	private var ipv4: PacketIPHeader {
		.ipv4(IPv4Header(source: [13, 14, 15, 16], destination: [17, 18, 19, 20]))
	}
	private var ipv6: PacketIPHeader {
		.ipv6(IPv6Header(source: .init(repeating: 0x11), destination: .init(repeating: 0x22)))
	}

	@Test("Every insufficient output capacity preserves the initialized prefix")
	func capacity() throws {
		let payload: InlineArray<3, UInt8> = [1, 2, 3]
		let builder = PacketBuilder(ip: ipv4, transport: .udp(sourcePort: 1, destinationPort: 2))
		for available in 0..<31 {
			withTemporaryAllocation(of: UInt8.self, capacity: available + 3) { output in
				output.append(repeating: 0xa5, count: 3)
				do throws(PacketBuildError) {
					try builder.write(payload: payload.span, to: &output)
					Issue.record("Accepted insufficient capacity")
				} catch {
					#expect(error == .insufficientCapacity(required: 31, available: available))
				}
				#expect(output.count == 3)
				for i in 0..<3 { #expect(output.span[i] == 0xa5) }
			}
		}
	}

	@Test("size / size_tcp: protocol limits, negative input, Int.max, and maximum packets")
	func lengths() throws {
		let transports: [PacketTransportHeader] = [
			.raw(protocolNumber: 200), .udp(sourcePort: 0, destinationPort: .max),
			.tcp(TCPHeader(sourcePort: 0, destinationPort: .max)),
			.icmpv4(.echoRequest(.init(id: 1, sequence: 2))),
		]
		for ip in [ipv4, ipv6] {
			for transport in transports {
				let builder = PacketBuilder(ip: ip, transport: transport)
				let base = try builder.size(payloadLength: 0)
				let maximum: Int
				if case .ipv6 = ip { maximum = 65535 - base + 40 } else { maximum = 65535 - base }
				#expect(try builder.size(payloadLength: maximum) == base + maximum)
				for invalid in [-1, maximum + 1, Int.max] {
					do throws(PacketBuildError) {
						_ = try builder.size(payloadLength: invalid)
						Issue.record("Accepted oversized payload")
					} catch {
						#expect(error == .invalidPayloadLength(actual: invalid, maximum: maximum))
					}
				}
				let payload = Array(repeating: UInt8(0x55), count: maximum)
				try withTemporaryAllocation(of: UInt8.self, capacity: base + maximum) { output in
					try builder.write(payload: payload.span, to: &output)
					#expect(output.count == base + maximum)
				}
			}
		}
	}

	@Test("ipv4_icmpv6: incompatible transport fails without partial output")
	func incompatibleICMP() {
		let builder = PacketBuilder(
			ip: ipv4,
			transport: .icmpv6(.echoRequest(.init(id: 1, sequence: 2)))
		)
		withTemporaryAllocation(of: UInt8.self, capacity: 100) { output in
			output.append(0xa5)
			do throws(PacketBuildError) {
				try builder.write(payload: Span(), to: &output)
				Issue.record("Accepted ICMPv6 in IPv4")
			} catch {
				#expect(error == .icmpv6InIPv4)
			}
			#expect(output.count == 1)
			#expect(output.span[0] == 0xa5)
		}
	}

	@Test("Options padding, invalid setters, and owned snapshots")
	func options() throws {
		var tcp = TCPHeader(sourcePort: 1, destinationPort: 2)
		var ip = IPv4Header(source: [1, 2, 3, 4], destination: [5, 6, 7, 8])
		for count in 0...40 {
			var bytes = Array(repeating: UInt8(0xaa), count: count)
			try tcp.setOptions(bytes.span)
			let snapshot = tcp
			bytes = Array(repeating: 0xbb, count: count)
			#expect(snapshot.optionsLength == (count + 3) / 4 * 4)
			let options = snapshot.options
			for i in options.indices { #expect(options[i] == (i < count ? 0xaa : 0)) }
			if count % 4 == 0 {
				try ip.setOptions(bytes.span)
				#expect(ip.headerLength == 20 + count)
			} else {
				let previous = ip.optionsLength
				do throws(PacketBuildError) {
					try ip.setOptions(bytes.span)
					Issue.record("Accepted unaligned IPv4 options")
				} catch {
					#expect(error == .invalidIPv4OptionsLength(count))
				}
				#expect(ip.optionsLength == previous)
			}
		}
		let tooMany = Array(repeating: UInt8(1), count: 41)
		do throws(PacketBuildError) {
			try tcp.setOptions(tooMany.span)
			Issue.record("Accepted too many TCP options")
		} catch {
			#expect(error == .invalidTCPOptionsLength(41))
		}
		#expect(tcp.optionsLength == 40)
		do throws(PacketBuildError) {
			try ip.setOptions(tooMany.span)
			Issue.record("Accepted too many IPv4 options")
		} catch {
			#expect(error == .invalidIPv4OptionsLength(41))
		}
		#expect(ip.optionsLength == 40)
		try tcp.setOptions(Span())
		try ip.setOptions(Span())
		#expect(tcp.headerLength == 20)
		#expect(ip.headerLength == 20)
	}

	@Test("Invalid bit-field values fail before writing")
	func invalidFields() {
		for field in 0..<4 {
			var ip4 = IPv4Header(source: [1, 2, 3, 4], destination: [5, 6, 7, 8])
			var ip6 = IPv6Header(source: .init(repeating: 0), destination: .init(repeating: 0))
			let expected: PacketBuildError
			switch field {
			case 0:
				ip4.dscp = 64
				expected = .invalidDSCP(64)
			case 1:
				ip4.ecn = 4
				expected = .invalidECN(4)
			case 2:
				ip4.fragmentOffset = 8192
				expected = .invalidFragmentOffset(8192)
			default:
				ip6.flowLabel = 0x100000
				expected = .invalidFlowLabel(0x100000)
			}
			let builder = PacketBuilder(
				ip: field == 3 ? .ipv6(ip6) : .ipv4(ip4),
				transport: .raw(protocolNumber: 0)
			)
			withTemporaryAllocation(of: UInt8.self, capacity: 100) { output in
				do throws(PacketBuildError) {
					try builder.write(payload: Span(), to: &output)
					Issue.record("Accepted invalid field")
				} catch {
					#expect(error == expected)
				}
				#expect(output.count == 0)
			}
		}
	}

	@Test("Reuse a builder and append multiple packets to uniquely owned storage")
	func reuse() throws {
		let builder = PacketBuilder(ip: ipv4, transport: .udp(sourcePort: 22, destinationPort: 23))
		let payload: InlineArray<4, UInt8> = [24, 25, 26, 27]
		var output = UniqueArray<UInt8>()
		for _ in 0..<2 {
			try output.append(addingCount: 32) { bytes throws(PacketBuildError) in
				try builder.write(payload: payload.span, to: &bytes)
			}
		}
		let equal = equalBytes(output.span.extracting(..<32), output.span.extracting(32...))
		#expect(equal)
	}

	@Test("UDP calculated zero is transmitted as all ones")
	func udpZero() throws {
		let builder = PacketBuilder(
			ip: .ipv4(IPv4Header(source: .init(repeating: 0), destination: .init(repeating: 0))),
			transport: .udp(sourcePort: 0, destinationPort: 0)
		)
		// Pseudo-header 17 + 10, UDP length 10, and payload 0xffda sum to 0xffff.
		let payload: InlineArray<2, UInt8> = [0xff, 0xda]
		try withTemporaryAllocation(of: UInt8.self, capacity: 30) { output in
			try builder.write(payload: payload.span, to: &output)
			let udp = try UDPHeaderView(output.span.extracting(20...))
			#expect(udp.checksum == 0xffff)
		}
	}
}

extension PacketBuilderSwiftTests {
	@Test("Maximum option headers and bit fields round-trip")
	func maximumHeaders() throws {
		var ip = IPv4Header(
			source: .init(repeating: 255),
			destination: .init(repeating: 0),
			timeToLive: 255
		)
		ip.dscp = 63
		ip.ecn = 3
		ip.fragmentOffset = 8191
		ip.identification = .max
		ip.moreFragments = true
		var tcp = TCPHeader(
			sourcePort: .max,
			destinationPort: .max,
			sequenceNumber: .max,
			windowSize: .max
		)
		tcp.acknowledgmentNumber = .max
		tcp.urgentPointer = .max
		tcp.ns = true
		tcp.fin = true
		tcp.syn = true
		tcp.rst = true
		tcp.psh = true
		tcp.ack = true
		tcp.urg = true
		tcp.ece = true
		tcp.cwr = true
		let options = InlineArray<40, UInt8>(repeating: 1)
		try ip.setOptions(options.span)
		try tcp.setOptions(options.span)
		let builder = PacketBuilder(ip: .ipv4(ip), transport: .tcp(tcp))
		#expect(try builder.size(payloadLength: 65415) == 65535)
		try withTemporaryAllocation(of: UInt8.self, capacity: 120) { output in
			try builder.write(payload: Span(), to: &output)
			let ipView = try IPv4HeaderView(output.span)
			#expect(ipView.headerLength == 60)
			#expect(ipView.totalLength == 120)
			#expect(ipView.dscp == 63)
			#expect(ipView.ecn == 3)
			#expect(ipView.fragmentOffset == 8191)
			#expect(ipView.isChecksumValid == true)
			let tcpView = try TCPHeaderView(output.span.extracting(60...))
			#expect(tcpView.headerLength == 60)
			#expect(tcpView.sequenceNumber == .max)
			#expect(tcpView.acknowledgmentNumber == .max)
			#expect(tcpView.urgentPointer == .max)
			#expect(try tcpView.checksum == (tcpView.calculateChecksumIPv4(ip: ipView, payload: Span())))
			#expect(output.span[72] == 0xf1)
			#expect(output.span[73] == 0xff)
		}
		var ip6 = IPv6Header(
			source: .init(repeating: 255),
			destination: .init(repeating: 0),
			hopLimit: 255
		)
		ip6.trafficClass = 255
		ip6.flowLabel = 0xfffff
		try withTemporaryAllocation(of: UInt8.self, capacity: 40) { output in
			try PacketBuilder(ip: .ipv6(ip6), transport: .raw(protocolNumber: 255)).write(
				payload: Span(),
				to: &output
			)
			let view = try IPv6HeaderView(output.span)
			#expect(view.flowLabel == 0xfffff)
			#expect(view.trafficClass == 255)
			#expect(view.hopLimit == 255)
			#expect(view.nextHeader == 255)
		}
	}

	@Test("Oversized payload errors precede capacity errors and preserve output")
	func oversizedPayload() {
		let builder = PacketBuilder(ip: ipv4, transport: .udp(sourcePort: 1, destinationPort: 2))
		let payload = Array(repeating: UInt8(0), count: 65508)
		withTemporaryAllocation(of: UInt8.self, capacity: 1) { output in
			output.append(0xa5)
			do throws(PacketBuildError) {
				try builder.write(payload: payload.span, to: &output)
				Issue.record("Accepted oversized payload")
			} catch {
				#expect(error == .invalidPayloadLength(actual: 65508, maximum: 65507))
			}
			#expect(output.count == 1)
			#expect(output.span[0] == 0xa5)
		}
	}
}
