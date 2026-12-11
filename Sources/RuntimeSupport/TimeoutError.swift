// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Failures of a structured timeout, preserving the operation's typed error.
package enum TimeoutError<Failure: Error>: Error {
	case expired
	case cancelled
	case operation(Failure)
	case clock(any Error)
}
