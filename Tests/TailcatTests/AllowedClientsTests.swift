// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Go Tailcat v0.8.0 cmd/tailcat `serve --allow`: each key is parsed with
// key.NodePublic.UnmarshalText into a KeySet whose Contains is AllowClient.

import Tailcat
import Testing

@Suite("tailcat allowed clients")
struct AllowedClientsTests {
	private static let key = "nodekey:" + String(repeating: "0123456789abcdef", count: 4)

	@Test("listed keys match the canonical text the server passes, in either hex case")
	func admitsListedKeys() async throws {
		let uppercase = "nodekey:" + Self.key.dropFirst("nodekey:".count).uppercased()
		let allow = try ServerConfiguration.allowedClients([uppercase])
		#expect(await allow(Self.key))
		#expect(await !allow("nodekey:" + String(repeating: "f", count: 64)))
	}

	@Test("an empty list admits no clients")
	func emptyAdmitsNone() async throws {
		let allow = try ServerConfiguration.allowedClients([String]())
		#expect(await !allow(Self.key))
	}

	private static let hex = String(key.dropFirst("nodekey:".count))
	private static let invalidKeys: [String] = [
		"",
		hex,
		"discokey:" + hex,
		String(key.dropLast()),
		key + "0",
		String(key.dropLast()) + "g",
		" " + key,
	]

	@Test("text that Go's UnmarshalText rejects is reported", arguments: invalidKeys)
	func rejectsInvalidText(text: String) {
		#expect(throws: TailcatError.invalidPublicKey(text)) {
			_ = try ServerConfiguration.allowedClients([Self.key, text])
		}
	}
}
