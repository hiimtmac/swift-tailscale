// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from ts_netmon/src/bsd/net_table/addr.rs at b44db0da2dc2.
import BART
import Testing
@testable import TransportNative

@testable import Transport

@Suite("ts_netmon::bsd::net_table::addr::test")
struct BSDAddressTests {
	@Test("unspec_chunk")
	func unspecified() throws {
		let bytes: [UInt8] = [0, 0, 0, 0]
		let result = try BSDAddress.parse(bytes.span)
		#expect(result.address == .unspecified)
		#expect(result.consumed == bytes.count)
	}

	@Test("ipv4")
	func ipv4() {
		#expect(BSDAddress.ipv4([224, 0, 0, 1].span) == .v4([224, 0, 0, 1]))
		#expect(BSDAddress.ipv4([224, 0, 0].span) == .v4([224, 0, 0, 0]))
	}

	@Test("ipv4_padded")
	func ipv4Padded() throws {
		#expect(try BSDAddress.ipv4Body([0, 0, 224, 0, 0, 1].span) == .v4([224, 0, 0, 1]))
	}

	@Test("ipv4_chunk")
	func ipv4Chunk() throws {
		let bytes: [UInt8] = [16, 2, 0, 0, 224, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]
		let result = try BSDAddress.parse(bytes.span)
		#expect(result.address == .ip(.v4([224, 0, 0, 1]), scope: 0))
		#expect(result.consumed == bytes.count)
	}

	@Test("ipv6_full_with_scope")
	func ipv6Scope() {
		let bytes = Array(UInt8(0)...15) + [0xa5, 0xa5, 0xa5, 0xa5]
		let result = BSDAddress.ipv6(bytes.span)
		#expect(result.address == .v6(InlineArray<16, UInt8> { UInt8($0) }))
		#expect(result.scope == 0xa5a5_a5a5)
	}

	@Test("ipv6_full_no_scope")
	func ipv6NoScope() {
		let result = BSDAddress.ipv6(Array(UInt8(0)...15).span)
		#expect(result.address == .v6(InlineArray<16, UInt8> { UInt8($0) }))
		#expect(result.scope == 0)
	}

	@Test("ipv6_partial")
	func ipv6Partial() {
		#expect(
			BSDAddress.ipv6([0xab, 0].span).address
				== .v6([0xab, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
		)
		#expect(BSDAddress.ipv6([UInt8]().span).address == .v6(.init(repeating: 0)))
		#expect(BSDAddress.ipv6([UInt8]().span).scope == 0)
	}

	@Test(
		"ipv6_kame_scope",
		arguments: [[UInt8](arrayLiteral: 0xff, 1), [0xff, 2], [0xfe, 0x80], [0xab, 0x80]]
	)
	func kame(prefix: [UInt8]) {
		let bytes = prefix + [0xab, 0xcd]
		let result = BSDAddress.ipv6(bytes.span)
		let embedded = prefix[0] != 0xab
		#expect(
			result.address
				== .v6(
					InlineArray<16, UInt8> { i in
						i < 2 ? prefix[i] : (!embedded && i < 4 ? bytes[i] : 0)
					}
				)
		)
		#expect(result.scope == (embedded ? 0xabcd : 0))
	}

	@Test("ipv6_chunk")
	func ipv6Chunk() throws {
		let bytes: [UInt8] = [
			28, 30, 0, 0, 0, 0, 0, 0, 255, 2, 0, 24, 0, 0, 0, 0, 0, 0, 0, 2, 255, 178, 11, 215, 0, 0, 0,
			0,
		]
		let result = try BSDAddress.parse(bytes.span)
		#expect(
			result.address
				== .ip(.v6([255, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 255, 178, 11, 215]), scope: 24)
		)
		#expect(result.consumed == bytes.count)
	}

	@Test("prefix_v4only")
	func prefixV4Only() throws {
		let bytes = BSDAddressFixtures.prefixV4Only
		let result = try BSDAddress.parseAll(bytes.span)
		#expect(
			result == [
				.ip(.v4([224, 0, 0, 0]), scope: 0),
				.link(index: 23, type: 0, name: "", hardware: []),
				.prefix(v4: 4, v6: nil),
				.ip(.v4([100, 64, 0, 20]), scope: 0),
			]
		)
	}

	@Test("trailing_empty")
	func trailingEmpty() throws {
		let bytes = BSDAddressFixtures.trailingEmpty
		let result = try BSDAddress.parseAll(bytes.span)
		#expect(
			result == [
				.ip(.v6([255, 255, 255, 255, 255, 255, 255, 255, 0, 0, 0, 0, 0, 0, 0, 0]), scope: 0),
				.link(index: 23, type: 1, name: "utun5", hardware: []),
				.ip(.v6([254, 128, 0, 0, 0, 0, 0, 0, 130, 169, 151, 255, 254, 25, 231, 111]), scope: 23),
			]
		)
	}

	@Test("Malformed lengths and truncated link fields produce typed errors")
	func malformed() {
		let samples: [[UInt8]] = [
			[0], [0, 2, 0, 0], [1, 2, 0, 0], [16, 2, 0, 0], [8, 18, 0, 0, 1, 100, 0, 0],
		]
		for bytes in samples {
			#expect(throws: NetworkMonitorError.malformedMessage) { try BSDAddress.parse(bytes.span) }
		}
	}

	@Test("Netmasks must be contiguous")
	func netmask() {
		#expect(BSDAddress.prefixLength(.v4([255, 255, 240, 0])) == 20)
		#expect(BSDAddress.prefixLength(.v4([255, 0, 255, 0])) == nil)
		#expect(BSDAddress.prefixLength(.v6(.init(repeating: 255))) == 128)
	}
}
