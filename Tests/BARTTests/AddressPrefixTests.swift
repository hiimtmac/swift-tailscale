// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Testing

@testable import BART

@Suite("BART address and prefix boundaries")
struct AddressPrefixTests {
	@Test("every changed address bit against every prefix length", arguments: [false, true])
	func changedBits(ipv6: Bool) {
		let bytes = InlineArray<16, UInt8> { UInt8(truncatingIfNeeded: $0 * 37 + 165) }
		let address: IPAddress =
			ipv6 ? .v6(bytes) : .v4([bytes[0], bytes[1], bytes[2], bytes[3]])
		let width = ipv6 ? 128 : 32
		#expect(address == address)
		for bit in 0..<width {
			var changed = bytes
			changed[bit / 8] ^= UInt8(1) << (7 - bit % 8)
			let query: IPAddress =
				ipv6 ? .v6(changed) : .v4([changed[0], changed[1], changed[2], changed[3]])
			#expect(address != query)
			for length in 0...width {
				let prefix = IPPrefix(address, length: UInt8(length))
				#expect(prefix.contains(address))
				#expect(prefix.contains(query) == (bit >= length))
				#expect(prefix.truncated.contains(query) == (bit >= length))
			}
		}
		let otherFamily: IPAddress = ipv6 ? .v4([0, 0, 0, 0]) : .v6(InlineArray(repeating: 0))
		#expect(address != otherFamily)
		#expect(!IPPrefix(address, length: 0).contains(otherFamily))
	}
}
