// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Test mapping: etherparse 0.19.0 checksum, UDP/ICMP and IPv4 checksum tests.

import Testing
import Wire

@Suite("etherparse::transport::udp_header::test")
struct UDPChecksumTests {
	@Test("calc_checksum_ipv4_raw") func ipv4Raw() throws {
		try compareChecksumReference("udp4")
		try udpZeroAndLength(version: 4)
	}

	@Test("calc_checksum_ipv6_raw") func ipv6Raw() throws {
		try compareChecksumReference("udp6")
		try udpZeroAndLength(version: 6)
	}

	@Test("calc_checksum_ipv6") func ipv6() throws {
		// Upstream calls with_ipv6_checksum here. Test the same calculated word;
		// packet construction has PacketBuilderTests.
		try compareChecksumReference("udp6", throughIP: true)
	}

	private func udpZeroAndLength(version: Int) throws {
		let bytes: [UInt8] = [0xff, 0xde, 0, 0, 0, 8, 0xab, 0xcd]
		let view = try UDPHeaderView(bytes.span)
		let empty: [UInt8] = []
		let zero4: InlineArray<4, UInt8> = .init(repeating: 0)
		let zero6: InlineArray<16, UInt8> = .init(repeating: 0)
		let result =
			version == 4
			? try view.calculateChecksumIPv4(source: zero4, destination: zero4, payload: empty.span)
			: try view.calculateChecksumIPv6(source: zero6, destination: zero6, payload: empty.span)
		#expect(result == 0xffff)
		let layer: ChecksumLayer = version == 4 ? .udpIPv4 : .udpIPv6
		let maximum: UInt64 = version == 4 ? 65527 : 4_294_967_287
		#expect(try layer.checkedLength(payloadLength: maximum, headerLength: 8) == maximum + 8)
		for count in [maximum + 1, UInt64(Int.max), UInt64.max] {
			#expect(
				throws: ChecksumError.payloadTooLong(actual: count, maxAllowed: maximum, layer: layer)
			) {
				try layer.checkedLength(payloadLength: count, headerLength: 8)
			}
		}
		if version == 4 {
			let payload = [UInt8](repeating: 0, count: 65528)
			#expect(
				throws: ChecksumError.payloadTooLong(actual: 65528, maxAllowed: 65527, layer: .udpIPv4)
			) {
				try view.calculateChecksumIPv4(source: zero4, destination: zero4, payload: payload.span)
			}
		}
	}
}

@Suite("etherparse::transport::icmpv4_type::test")
struct ICMPv4ChecksumTests {
	@Test("calc_checksum") func calculate() throws {
		try compareChecksumReference("icmp4")
	}
}

@Suite("etherparse::transport::icmpv6_type::test")
struct ICMPv6ChecksumTests {
	@Test("calc_checksum") func calculate() throws {
		try compareChecksumReference("icmp6")
	}
}

@Suite("Wire checksum differential coverage")
struct ChecksumDifferentialTests {
	@Test("TCP raw checksum includes all header options and odd payloads")
	func tcp() throws {
		try compareChecksumReference("tcp4")
		try compareChecksumReference("tcp6")
	}

	@Test("IPv4 checksum includes options")
	func ipv4() throws {
		try compareChecksumReference("ipv4")
	}

	@Test("IP view overloads use only source and destination addresses")
	func ipOverloads() throws {
		for kind in ["udp4", "tcp4", "tcp6"] { try compareChecksumReference(kind, throughIP: true) }
	}
}

private func compareChecksumReference(
	_ kind: String,
	throughIP: Bool = false
) throws {
	var cases = 0
	for row in checksumReferenceCases.split(separator: "\n") {
		let fields = row.split(separator: "|", omittingEmptySubsequences: false)
		guard fields[0] == kind else { continue }
		cases += 1
		let source = checksumHex(fields[1])
		let destination = checksumHex(fields[2])
		let header = checksumHex(fields[3])
		let count = Int(fields[4])!
		let seed = Int(fields[5])!
		let payload = (0..<count).map { UInt8(truncatingIfNeeded: seed * 17 + $0 * 31) }
		let expected = UInt16(fields[6])!
		let zeroAddress = [UInt8](repeating: 0, count: 16)
		let src = source.isEmpty ? zeroAddress : source
		let dst = destination.isEmpty ? zeroAddress : destination
		let src4: InlineArray<4, UInt8> = InlineArray { src[$0] }
		let dst4: InlineArray<4, UInt8> = InlineArray { dst[$0] }
		let src6: InlineArray<16, UInt8> = InlineArray { src[$0] }
		let dst6: InlineArray<16, UInt8> = InlineArray { dst[$0] }
		// Deliberately inconsistent length and protocol claims must not influence
		// the transport checksum's address-only IP convenience overload.
		let ip4 = IPv4HeaderCase(
			ihl: 5,
			dscp: 0,
			ecn: 0,
			totalLength: 0,
			identification: 0,
			dontFragment: false,
			moreFragments: false,
			fragmentOffset: 0,
			timeToLive: 0,
			protocolNumber: 255,
			checksum: 0,
			source: src4,
			destination: dst4,
			options: []
		).bytes
		let ip6 = IPv6HeaderCase(
			trafficClass: 0,
			flowLabel: 0,
			payloadLength: 0,
			nextHeader: 255,
			hopLimit: 0,
			source: src6,
			destination: dst6
		).bytes
		for offset in 0..<8 {
			let storage = [UInt8](repeating: 0xa5, count: offset) + header + payload + [0xff]
			let bytes = storage.span.extracting(offset..<(offset + header.count + payload.count))
			let data = bytes.extracting(header.count...)
			let actual: UInt16
			switch kind {
			case "udp4":
				let view = try UDPHeaderView(bytes)
				actual =
					throughIP
					? try view.calculateChecksumIPv4(ip: IPv4HeaderView(ip4.span), payload: data)
					: try view.calculateChecksumIPv4(source: src4, destination: dst4, payload: data)
			case "udp6":
				let view = try UDPHeaderView(bytes)
				actual =
					throughIP
					? try view.calculateChecksumIPv6(ip: IPv6HeaderView(ip6.span), payload: data)
					: try view.calculateChecksumIPv6(source: src6, destination: dst6, payload: data)
			case "tcp4":
				let view = try TCPHeaderView(bytes)
				actual =
					throughIP
					? try view.calculateChecksumIPv4(ip: IPv4HeaderView(ip4.span), payload: data)
					: try view.calculateChecksumIPv4(source: src4, destination: dst4, payload: data)
			case "tcp6":
				let view = try TCPHeaderView(bytes)
				actual =
					throughIP
					? try view.calculateChecksumIPv6(ip: IPv6HeaderView(ip6.span), payload: data)
					: try view.calculateChecksumIPv6(source: src6, destination: dst6, payload: data)
			case "ipv4": actual = try IPv4HeaderView(bytes).calculateChecksum()
			case "icmp4": actual = try ICMPv4View(bytes).calculateChecksum()
			case "icmp6":
				actual = try ICMPv6View(bytes).calculateChecksum(source: src6, destination: dst6)
			default: preconditionFailure("Unexpected fixture protocol")
			}
			#expect(actual == expected, "\(kind) case \(cases), offset \(offset)")
		}
	}
	#expect(cases == (kind.hasPrefix("icmp") ? 512 : 256))
}
