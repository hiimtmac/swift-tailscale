// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package enum NetworkCheckError: Error, Equatable, Sendable {
	case io
	case httpStatus
	case invalidParameter
	case unexpected
	case cancelled
}
