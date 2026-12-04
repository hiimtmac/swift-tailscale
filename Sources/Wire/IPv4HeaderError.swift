// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Failure to read an IPv4 header or interpret its declared payload length.
@usableFromInline package enum IPv4HeaderError: Error, Equatable {
	case truncated(required: Int, actual: Int)
	case unexpectedVersion(UInt8)
	case invalidHeaderLength(UInt8)
	case totalLengthTooSmall(required: Int, actual: Int)
}
