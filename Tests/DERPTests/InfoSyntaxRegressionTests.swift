// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Go 1.25.3 encoding/json policy: malformed unknown numbers reject, while
// arbitrary-precision unknown values remain valid. The Foundation baseline
// accepted the three malformed numeric cases (`Sources/JSONSupport/JSONSupport.docc/GoJSONPolicy.md`).
import Testing

@testable import DERP

@Suite("DERP New Codable syntax boundary")
struct InfoSyntaxRegressionTests {
	@Test(
		"Malformed keys and unknown numbers reject",
		arguments: [
			#"{"version":2,x":3}"#,
			#"{"unknown":0,x":3,"version":2}"#,
			#"{"tokenBucketBytesBurst":4,x":3,"version":2}"#,
			#"{"unknown":{"a":1,x":3},"version":2}"#,
			#"{"unknown":01,"version":2}"#,
			#"{"unknown":{"number":1e+},"version":2}"#,
			#"{"unknown":[1.],"version":2}"#,
		]
	)
	func invalid(_ text: String) {
		let bytes = Array(text.utf8)
		#expect(throws: HandshakeError.invalidJSON) { try ServerInfoPayload.decode(bytes.span) }
	}

	@Test("Unknown numbers retain arbitrary precision")
	func arbitraryNumbers() throws {
		let text =
			#"{"unknown":[1e100000,-1e-100000,340282366920938463463374607431768211456],"version":2}"#
		let bytes = Array(text.utf8)
		#expect(try ServerInfoPayload.decode(bytes.span).version == 2)
	}
}
