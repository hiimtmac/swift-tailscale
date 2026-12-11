// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import DERP
/// Errors at the TCP/TLS/HTTP boundary. DERP authentication has its own error type.
package enum ConnectionError: Error, Equatable, Sendable {
	case invalidEndpoint
	case httpStatus(Int)
	case unexpectedEOF
	case timedOut
	case cancelled
	case io(String)
	/// The DERP or WebSocket upgrade exchange failed after any TLS handshake
	/// succeeded: Go's derphttp `upgradeError`, which its WebSocket fallback
	/// retries.
	indirect case upgrade(ConnectionError)
}
