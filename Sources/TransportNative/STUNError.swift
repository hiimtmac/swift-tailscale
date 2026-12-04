// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package enum STUNError: Error, Equatable {
	case notSTUN, notSuccessResponse, malformedAttributes, missingAddress
	case alreadyStarted, cancelled, io, clockFailed
}
