// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package enum MessageError: Error, Equatable {
	case empty
	case invalidType(UInt8)
	/// The transport size is a minimum; other message sizes are exact.
	case invalidLength(expected: Int, actual: Int)
	case insufficientCapacity(required: Int, available: Int)
}
