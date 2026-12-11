// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from smoltcp 0.14.0 iface/interface/tests/ipv6.rs.
import BART
import Testing

@testable import Netstack

@Suite("smoltcp::iface::interface::tests::ipv6")
struct IPv6SourceAddressTests {
	private let loopback = IPv6SourceAddressTests.ip([0, 0, 0, 0, 0, 0, 0, 1])
	private let link = IPv6SourceAddressTests.ip([0xfe80, 0, 0, 0, 0, 0, 0, 1])
	private let unique1 = IPv6SourceAddressTests.ip([0xfd00, 0, 0, 201, 1, 1, 1, 2])
	private let unique2 = IPv6SourceAddressTests.ip([0xfd01, 0, 0, 201, 1, 1, 1, 2])
	private let global = IPv6SourceAddressTests.ip([0x2001, 0x0db8, 3, 0, 0, 0, 0, 1])

	private var destinations: [IPAddress] {
		[
			loopback, IPv6SourceAddressTests.ip([0xfe80, 0, 0, 0, 0, 0, 0, 42]),
			IPv6SourceAddressTests.ip([0xfd00, 0, 0, 201, 1, 1, 1, 1]),
			IPv6SourceAddressTests.ip([0xfd01, 0, 0, 201, 1, 1, 1, 1]),
			IPv6SourceAddressTests.ip([0xfd02, 0, 0, 201, 1, 1, 1, 1]),
			IPv6SourceAddressTests.ip([0xfd01, 0, 0, 201, 1, 1, 1, 3]),
			IPv6SourceAddressTests.ip([0xff02, 0, 0, 0, 0, 0, 0, 1]),
			IPv6SourceAddressTests.ip([0x2001, 0x0db8, 3, 0, 0, 0, 0, 2]),
			IPv6SourceAddressTests.ip([0x2001, 0x0db9, 3, 0, 0, 0, 0, 2]),
		]
	}

	@Test("get_source_address")
	func multiple() throws {
		var configuration = NetstackConfiguration()
		configuration.addressCapacity = 4
		var interface = StackInterface(configuration: configuration)
		// The wrapper stores /128 host prefixes. These original cases have the
		// same result as the dependency test's /64 prefixes.
		try interface.setAddresses([link, unique1, unique2, global])
		let expected = [loopback, link, unique1, unique2, unique1, unique2, link, global, global]
		for (destination, source) in zip(destinations, expected) {
			#expect(interface.sourceIPv6(for: destination) == source)
		}
	}

	@Test("get_source_address_only_link_local")
	func linkLocal() throws {
		var interface = StackInterface(configuration: .init())
		try interface.setAddresses([link])
		for destination in destinations {
			#expect(interface.sourceIPv6(for: destination) == (destination == loopback ? loopback : link))
		}
	}

	@Test("get_source_address_empty_interface")
	func empty() {
		let interface = StackInterface(configuration: .init())
		for destination in destinations { #expect(interface.sourceIPv6(for: destination) == loopback) }
	}

	@Test("smoltcp::wire::ipv6::tests::test_scope")
	func scope() {
		let scopes: [(UInt16, UInt8)] = [(1, 1), (2, 2), (3, 255), (4, 4), (5, 5), (8, 8), (14, 14)]
		for (value, expected) in scopes {
			#expect(IPv6SourceAddressTests.ip([0xff00 | value, 0, 0, 0, 0, 0, 0, 1]).stackScope == expected)
		}
		#expect(link.stackScope == 2)
		#expect(unique1.stackScope == 14)
		#expect(global.stackScope == 14)
		#expect(loopback.stackScope == 255)
	}
}

extension IPv6SourceAddressTests {
	fileprivate static func ip(_ words: [UInt16]) -> IPAddress {
		.v6(InlineArray { i in UInt8(truncatingIfNeeded: words[i / 2] >> (i.isMultiple(of: 2) ? 8 : 0)) })
	}
}
