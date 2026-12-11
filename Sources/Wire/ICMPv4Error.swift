// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

@usableFromInline package enum ICMPv4Error: Error, Equatable {
	case truncated(required: Int, actual: Int)
	/// Code-zero timestamp requests (13) and replies (14) require exactly 20 bytes.
	case timestampLength(type: UInt8, actual: Int)
}
