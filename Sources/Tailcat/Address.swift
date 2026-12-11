// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// A compact, URL-safe Tailcat address that a server gives its clients: `tc`
/// followed by the unpadded base64url CBOR form of a ``ConnectionInfo``. An
/// address with a pre-shared key is a secret.
package struct Address: Sendable, Hashable, CustomStringConvertible {
	package static let prefix = "tc"

	package let text: String

	package init(text: String) {
		self.text = text
	}

	package var description: String { text }
}
