// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Tests adapted from etherparse 0.19.0 tcp_option_element.rs / tcp_option_read_error.rs.

import Testing
import Wire

@Suite("etherparse::transport::tcp_option_element::test")
struct TCPOptionValueTests {
	@Test("clone_eq")
	func cloneEquality() throws {
		let bytes: [UInt8] = [
			1, 2, 4, 0, 123, 3, 3, 123, 4, 2,
			5, 26, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4,
			0, 0, 0, 5, 0, 0, 0, 6, 8, 10, 0, 0, 0, 123, 0, 0, 1, 200,
		]
		var iterator = TCPOptionsIterator(bytes.span)
		for expected in [
			"nop", "mss,123", "ws,123", "permitted", "sack,1,2,3,4,5,6", "ts,123,456",
		] {
			let decoded = try iterator.next()
			let value = try #require(decoded)
			let copy = value
			#expect(copy == value)
			#expect(copy.tcpOptionRecord() == expected)
		}
	}
}

@Suite("etherparse::transport::tcp_option_read_error::test")
struct TCPOptionReadErrorTests {
	@Test("clone_eq")
	func cloneEquality() {
		let value = TCPOptionReadError.unexpectedEnd(optionID: 123, expected: 5, actual: 4)
		let copy = value
		#expect(copy == value)
	}
}
