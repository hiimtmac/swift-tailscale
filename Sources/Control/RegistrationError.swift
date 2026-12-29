// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Noise

package enum RegistrationError: Error, Equatable {
	case invalidURL
	case transport
	case httpStatus(Int)
	case invalidResponse
	case responseTooLarge
	case invalidChallenge
	case noise
	case machineNotAuthorized(authURL: String?)
	/// The server requires a new node key (Go regenerates it and registers again).
	/// On a locked tailnet it returns the old key's signature, which this node
	/// re-signs for the new one.
	case nodeKeyExpired(signature: [UInt8]?)
	case authorizationAlreadyStarted
	case timedOut
	/// Control asked the client to wait (HTTP 429, or 503 with Retry-After).
	case rateLimited(retryAfter: Duration)
	/// Control refused a logout with this user-visible reason, as Go's
	/// `doLogin` returns `vizerror.New(resp.Error)`.
	case rejected(String)
	case cancelled

	/// Whether every retry would get the same answer.
	package var isTerminal: Bool {
		switch self {
		case .machineNotAuthorized(authURL: nil), .nodeKeyExpired: true
		default: false
		}
	}

	/// The error for a log, without the bytes of a returned signature.
	package var label: String {
		if case .nodeKeyExpired = self { "nodeKeyExpired" } else { "\(self)" }
	}

	package static func wrapping(_ error: any Error) -> Self {
		if Task.isCancelled || error is CancellationError { return .cancelled }
		if error is ControlNoiseError { return .noise }
		return error as? Self ?? .transport
	}
}
