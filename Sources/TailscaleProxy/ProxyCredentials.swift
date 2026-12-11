// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import PlatformFoundation

/// Per-instance capability for the loopback listener. Treat both fields as secrets.
/// Credentials travel only over the local socket; destination TLS remains end-to-end.
public struct ProxyCredentials: Sendable {
	public let username: String
	public let password: String

	init() {
		var random = SystemRandomNumberGenerator()
		username = (0..<2).map { _ in Self.randomWord(using: &random) }.joined()
		password = (0..<4).map { _ in Self.randomWord(using: &random) }.joined()
	}

	private static func randomWord(using random: inout SystemRandomNumberGenerator) -> String {
		let value = String(random.next(), radix: 16)
		return String(repeating: "0", count: 16 - value.count) + value
	}

	init(
		username: String,
		password: String
	) {
		self.username = username
		self.password = password
	}

	var basicToken: String { Data((username + ":" + password).utf8).base64EncodedString() }

	func accepts(
		username: [UInt8],
		password: [UInt8]
	) -> Bool {
		// Evaluate both comparisons, including on a username mismatch (Go's policy).
		let user = Self.matches(username, Array(self.username.utf8))
		let password = Self.matches(password, Array(self.password.utf8))
		return (user | password) == 0
	}

	func accepts(basicToken: String) -> Bool {
		Self.matches(Array(basicToken.utf8), Array(self.basicToken.utf8)) == 0
	}

	private static func matches(
		_ offered: [UInt8],
		_ expected: [UInt8]
	) -> Int {
		var difference = offered.count ^ expected.count
		for index in expected.indices {
			difference |= Int(expected[index] ^ (index < offered.count ? offered[index] : 0))
		}
		return difference
	}
}

/// Printing, debugging and `dump` show the username and redact the password, so
/// logging a configuration cannot leak the listener's capability.
extension ProxyCredentials: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
	public var description: String { "ProxyCredentials(username: \(username), password: [redacted])" }
	public var debugDescription: String { description }
	public var customMirror: Mirror { Mirror(self, children: ["username": username, "password": "[redacted]"]) }
}
