// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from tailscale-rs b44db0da2dc2cc4becd58d1337e81267cf426e17,
// crates/data_structures/ts_bart/src/test_util.rs (unchanged from v0.6.1).

import BART
import Testing

@Suite("ts_bart::test_util")
struct TestUtilTests {
	@Test("significant_octets_eq")
	func significantOctetsEqual() {
		let ipv4 = IPPrefix.pfx("96.0.0.0/3").significantOctets()
		let ipv6 = IPPrefix.pfx("6000::/3").significantOctets()
		#expect(ipv4 == ipv6)
		#expect(ipv4 == [0x60])
		#expect(ipv6 == [0x60])
	}
}

extension IPPrefix {
	// Test-generator identity deliberately omits the address family. The self
	// length is compared separately by the caller, as in Rust's unique_prefixes.
	// A variable-length owned Array keeps this test helper simple; production
	// addresses continue to use InlineArray storage.
	func significantOctets() -> [UInt8] {
		let normalized = self.truncated
		let count = (Int(self.length) + 7) / 8
		return (0..<count).map { normalized.address[$0] }
	}
}
