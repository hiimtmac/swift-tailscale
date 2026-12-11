// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Keys

extension ServerConfiguration {
	/// An ``allowClient`` decision that admits exactly these clients, as Go's
	/// `KeySet.Contains` does for `serve --allow`. Each key is node public key text
	/// (`nodekey:` and 64 hex digits, in either case), parsed as Go parses it, so
	/// keys from configuration or user input match the canonical lowercase text
	/// the server passes to ``allowClient``. An empty list admits no clients,
	/// unlike a `nil` ``allowClient``, which admits all.
	///
	/// ```swift
	/// var configuration = ServerConfiguration()
	/// configuration.allowClient = try ServerConfiguration.allowedClients(allowList)
	/// ```
	///
	/// - Throws: ``TailcatError/invalidPublicKey(_:)`` with the first key that does not parse.
	public static func allowedClients(
		_ publicKeys: some Sequence<String>
	) throws(TailcatError) -> @Sendable (_ clientPublicKey: String) async -> Bool {
		var allowed: Set<String> = []
		for text in publicKeys {
			guard let key = try? NodePublicKey(text: text) else { throw .invalidPublicKey(text) }
			allowed.insert(key.description)
		}
		return { [allowed] clientPublicKey in allowed.contains(clientPublicKey) }
	}
}
