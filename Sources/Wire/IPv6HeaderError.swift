// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Failure to read the fixed IPv6 base header.
@usableFromInline package enum IPv6HeaderError: Error, Equatable {
	case truncated(required: Int, actual: Int)
	case unexpectedVersion(UInt8)
}
