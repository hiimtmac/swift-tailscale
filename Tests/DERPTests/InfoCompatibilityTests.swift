// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// New encoding/json compatibility cases beyond Codable's synthesized defaults.

import Testing

@testable import DERP

@Suite("DERP Go JSON edge cases")
struct InfoCompatibilityTests {
	@Test("fraction/exponent syntax is not a Go integer", arguments: ["2.0", "2e0", "2E+0", "-0.0"])
	func integerSyntax(_ number: String) {
		let bytes = Array("{\"version\":\(number)}".utf8)
		#expect(throws: HandshakeError.invalidJSON) { try ServerInfoPayload.decode(bytes.span) }
	}

	@Test("later fields overwrite earlier aliases, and null leaves the previous value")
	func orderedFields() throws {
		for json in [
			#"{"version":1,"version":2}"#,
			#"{"VERSION":1,"Version":2}"#,
			#"{"version":2,"VERSION":null}"#,
			#"{"version":null,"VERSION":2}"#,
			#"{"ver\u0073ion":2}"#,
			#"{"verſion":2}"#,
		] {
			let bytes = Array(json.utf8)
			#expect(try ServerInfoPayload.decode(bytes.span).version == 2)
		}
		let invalid = Array(#"{"version":"bad","version":2}"#.utf8)
		#expect(throws: HandshakeError.invalidJSON) { try ServerInfoPayload.decode(invalid.span) }
	}
}
