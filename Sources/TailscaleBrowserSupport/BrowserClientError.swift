// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Errors omit credentials, persisted keys and remote response bodies.
public enum BrowserClientError: Error, Sendable, Equatable {
	case connectionFailed
	case requestFailed
	case invalidConfiguration
	case invalidRequest
	case peerUnavailable
	case connectionLimit
	case closed
	case cancelled
	case timedOut
	case responseTooLarge
	case identityInUse
	/// The control server did not authorize this node. Open `url` to log in or
	/// approve it, then connect again with the same saved identity.
	case needsLogin(url: String)
	/// The auth key was rejected, or the saved node was removed or expired without
	/// an interactive login, or control supplied a login URL the client cannot open.
	case authenticationRejected
	/// The control server could not be reached or did not complete its handshake.
	case controlUnreachable
}

extension BrowserClientError {
	@_spi(BrowserSupport)
	public var isLoginRequired: Bool {
		if case .needsLogin = self { return true }
		return false
	}
}
