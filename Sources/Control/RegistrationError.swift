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
	case nodeKeyExpired
	case authorizationAlreadyStarted
	case timedOut
	/// Control asked the client to wait (HTTP 429, or 503 with Retry-After).
	case rateLimited(retryAfter: Duration)
	/// Control refused a logout with this user-visible reason, as Go's
	/// `doLogin` returns `vizerror.New(resp.Error)`.
	case rejected(String)
	case cancelled

	package static func wrapping(_ error: any Error) -> Self {
		if Task.isCancelled || error is CancellationError { return .cancelled }
		if error is ControlNoiseError { return .noise }
		return error as? Self ?? .transport
	}
}
