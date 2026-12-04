// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

@usableFromInline package enum ICMPv6Error: Error, Equatable {
	case truncated(required: Int, actual: Int)
	/// ICMPv6 length must fit the pseudo-header's unsigned 32-bit length field.
	case tooLong(actual: UInt64)
}
