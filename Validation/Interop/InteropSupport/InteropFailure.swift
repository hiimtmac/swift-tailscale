// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Carries the existing probe diagnostic without exposing production error types.
package struct InteropFailure: Error, CustomStringConvertible {
	package let description: String

	init(_ error: some Error) {
		description = String(describing: error)
	}
}
