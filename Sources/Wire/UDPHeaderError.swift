// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Failure to read the fixed eight-byte UDP header.
@usableFromInline package enum UDPHeaderError: Error, Equatable {
	case truncated(required: Int, actual: Int)
}
