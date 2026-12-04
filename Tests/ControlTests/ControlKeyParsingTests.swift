// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
import Keys
import Testing

@Suite("Borrowed Control public-key decoding")
struct ControlKeyParsingTests {
	@Test("Plain and escaped key text retain exact owned key bytes")
	func keyStrings() throws {
		let hex = String(repeating: "aB", count: 32)
		let expected = try NodePublicKey(text: "nodekey:" + hex)
		for text in [
			"nodekey:" + hex, #"node\u006bey:"# + hex,
			"nodekey:" + String(repeating: #"\u0061B"#, count: 32),
		] {
			let bytes = Array("{\"Key\":\"\(text)\"}".utf8)
			let node = try ControlJSON.decode(Node.self, from: bytes.span)
			#expect(node.key == expected)
		}
		// Go's json null leaves the zero key.
		let null = Array("null".utf8)
		let key = try ControlJSON.decode(NodePublicKey.self, from: null.span)
		#expect(key == NodePublicKey(bytes: .init(repeating: 0)))
	}

	@Test("Borrowing does not weaken prefix, length, hex or JSON type checks")
	func malformed() {
		// Go's parseHex rejects an empty string for its missing prefix.
		for text in [#""""#, #""nodekey:0""#, #""NODEKEY:00""#, #""nodekey:gg""#, "false", "12", "[]"] {
			let bytes = Array(text.utf8)
			#expect(throws: ControlJSONError.invalidJSON) {
				try ControlJSON.decode(NodePublicKey.self, from: bytes.span)
			}
		}
	}
}
