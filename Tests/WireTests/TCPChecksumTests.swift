// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Tests from etherparse 0.19.0 src/transport/tcp_header_slice.rs.

import Testing
import Wire

@Suite("etherparse::transport::tcp_header_slice::test")
struct TCPChecksumTests {
	@Test("calc_checksum_ipv4")
	func checksumIPv4() throws {
		try checkIPv4(raw: false)
	}

	@Test("calc_checksum_ipv4_raw")
	func checksumIPv4Raw() throws {
		try checkIPv4(raw: true)
	}

	@Test("calc_checksum_ipv6")
	func checksumIPv6() throws {
		try checkIPv6(raw: false)
	}

	@Test("calc_checksum_ipv6_raw")
	func checksumIPv6Raw() throws {
		try checkIPv6(raw: true)
	}

	private func checkIPv4(raw: Bool) throws {
		for (index, sample) in tcpIPv4ChecksumCases.enumerated() {
			let source: InlineArray<4, UInt8> = InlineArray { sample.source[$0] }
			let destination: InlineArray<4, UInt8> = InlineArray { sample.destination[$0] }
			let bytes = sample.header.bytes
			let ip = IPv4HeaderCase(
				ihl: 5,
				dscp: 0,
				ecn: 0,
				totalLength: UInt16(20 + bytes.count + sample.payload.count),
				identification: 0,
				dontFragment: true,
				moreFragments: false,
				fragmentOffset: 0,
				timeToLive: index == 0 ? 0 : 20,
				protocolNumber: 6,
				checksum: 0,
				source: source,
				destination: destination,
				options: []
			).bytes
			let tcp = try TCPHeaderView(bytes.span)
			let value =
				raw
				? try tcp.calculateChecksumIPv4(
					source: source,
					destination: destination,
					payload: sample.payload.span
				)
				: try tcp.calculateChecksumIPv4(ip: IPv4HeaderView(ip.span), payload: sample.payload.span)
			#expect(value == sample.expected)
		}
		var bytes = [UInt8](repeating: 0, count: 20)
		bytes[12] = 0x50
		let payload = [UInt8](repeating: 0, count: 65516)
		let tcp = try TCPHeaderView(bytes.span)
		let zero: InlineArray<4, UInt8> = .init(repeating: 0)
		#expect(throws: ChecksumError.payloadTooLong(actual: 65516, maxAllowed: 65515, layer: .tcpIPv4)) {
			try tcp.calculateChecksumIPv4(source: zero, destination: zero, payload: payload.span)
		}
	}

	private func checkIPv6(raw: Bool) throws {
		let sample = tcpIPv6ChecksumCase
		let source: InlineArray<16, UInt8> = InlineArray { sample.source[$0] }
		let destination: InlineArray<16, UInt8> = InlineArray { sample.destination[$0] }
		let bytes = sample.header.bytes
		let ip = IPv6HeaderCase(
			trafficClass: 1,
			flowLabel: 0x81806,
			payloadLength: UInt16(bytes.count + sample.payload.count),
			nextHeader: 6,
			hopLimit: 40,
			source: source,
			destination: destination
		).bytes
		let tcp = try TCPHeaderView(bytes.span)
		let value =
			raw
			? try tcp.calculateChecksumIPv6(
				source: source,
				destination: destination,
				payload: sample.payload.span
			)
			: try tcp.calculateChecksumIPv6(ip: IPv6HeaderView(ip.span), payload: sample.payload.span)
		#expect(value == sample.expected)
		// Upstream fabricates a >4 GiB slice. Exercise the same production guard safely.
		#expect(
			throws: ChecksumError.payloadTooLong(
				actual: 4_294_967_276,
				maxAllowed: 4_294_967_275,
				layer: .tcpIPv6
			)
		) {
			try ChecksumLayer.tcpIPv6.checkedLength(payloadLength: 4_294_967_276, headerLength: 20)
		}
	}
}
