// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Inputs and first-prefix assertions ported from ipnet 2.12.2, src/ipnet.rs,
// tests for issue #70.
// Swift also checks every emitted prefix at the filter's excluded upper boundary.
import BART
import Control
import Testing

@Suite("ipnet::ipnet::tests")
struct UpstreamIPRangeTests {
	@Test("test_ipv4_subnets_zero_max_minus_one")
	func ipv4() throws {
		let prefixes = try IPRange("0.0.0.0-255.255.255.254").prefixes
		let excluded = try IPAddressText("255.255.255.255")
		#expect(prefixes.count == 32)
		#expect(!prefixes[0].prefix.contains(excluded.address))
		#expect(prefixes.allSatisfy { !$0.prefix.contains(excluded.address) })
		#expect(prefixes.last?.text == "255.255.255.254/32")
	}

	@Test("test_ipv6_subnets_zero_max_minus_one")
	func ipv6() throws {
		let prefixes = try IPRange("::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe").prefixes
		let excluded = try IPAddressText("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")
		#expect(prefixes.count == 128)
		#expect(!prefixes[0].prefix.contains(excluded.address))
		#expect(prefixes.allSatisfy { !$0.prefix.contains(excluded.address) })
		#expect(prefixes.last?.text == "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe/128")
	}
}
