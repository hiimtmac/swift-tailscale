// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package enum MapPollingError: Error, Equatable {
	case connection(RegistrationError)
	case httpStatus(Int)
	/// Control asked the client to wait (HTTP 429, or 503 with Retry-After).
	case rateLimited(retryAfter: Duration)
	case invalidResponse
	case truncatedResponse
	case missingInitialNode
	case cancelled

	package static func wrapping(_ error: any Error) -> Self {
		if Task.isCancelled || error is CancellationError { return .cancelled }
		if let error = error as? Self { return error }
		return .connection(.wrapping(error))
	}
}
