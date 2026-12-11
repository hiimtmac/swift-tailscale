// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Failure to read the TCP header and its declared options bytes.
@usableFromInline package enum TCPHeaderError: Error, Equatable {
	case truncated(required: Int, actual: Int)
	case dataOffsetTooSmall(UInt8)
}
