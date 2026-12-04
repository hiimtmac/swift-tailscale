// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Testing

@testable import DERP

@Suite("DERP JSON wire encoding")
struct InfoEncodingTests {
	@Test("Go wire rejects BOM, UTF-16 and UTF-32 despite Foundation auto-detection")
	func rejectsOtherEncodings() {
		let json = Array(#"{"version":2}"#.utf8)
		let encodings: [[UInt8]] = [
			[0xef, 0xbb, 0xbf] + json,
			json.flatMap { [$0, 0] },
			json.flatMap { [0, $0] },
			json.flatMap { [$0, 0, 0, 0] },
			json.flatMap { [0, 0, 0, $0] },
			[0xff, 0xfe] + json.flatMap { [$0, 0] },
			[0xfe, 0xff] + json.flatMap { [0, $0] },
		]
		for bytes in encodings {
			#expect(throws: HandshakeError.invalidJSON) { try ServerInfoPayload.decode(bytes.span) }
		}
	}
}
