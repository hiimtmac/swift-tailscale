// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import CryptoPrimitives

/// Directional native cipher keys. Transport owns nonce/replay policy, not this
/// handshake result. Names stay fixed regardless of the local endpoint's role.
package struct Session: ~Copyable, Sendable {
	package let initiatorToResponder: ChaCha20Poly1305
	package let responderToInitiator: ChaCha20Poly1305
	package let role: Role

	init(
		initiatorToResponder: consuming ChaCha20Poly1305,
		responderToInitiator: consuming ChaCha20Poly1305,
		role: Role
	) {
		self.initiatorToResponder = initiatorToResponder
		self.responderToInitiator = responderToInitiator
		self.role = role
	}

	package var description: String { "Session([redacted])" }
	package var debugDescription: String { description }

	/// Transfer both native owners without exposing a frozen cross-module layout.
	/// The callback consumes each key; no borrowed key can outlive this operation.
	package consuming func withDirectionalKeys<Result: ~Copyable>(
		_ body: (consuming ChaCha20Poly1305, consuming ChaCha20Poly1305, Role) -> Result
	) -> Result {
		body(initiatorToResponder, responderToInitiator, role)
	}
}
