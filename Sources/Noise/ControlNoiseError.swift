// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Errors are terminal at the stream boundary. Remote hints are unauthenticated
/// and are deliberately not exposed as trusted server diagnostics.
package enum ControlNoiseError: Error, Equatable, Sendable {
	case invalidHeader
	case invalidLength
	case incompleteFrame
	case handshakeFailed
	case authenticationFailed
	case encryptionFailed
	case nonceExhausted
	case closed
	case cancelled
	case invalidReadSize
	case io(String)

	static func wrapping(_ error: any Error) -> Self {
		if Task.isCancelled { return .cancelled }
		if let error = error as? Self { return error }
		return .io(String(describing: error))
	}
}
