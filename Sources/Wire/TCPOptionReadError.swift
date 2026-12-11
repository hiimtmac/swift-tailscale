// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package enum TCPOptionReadError: Error, Equatable, Sendable {
	case unexpectedEnd(optionID: UInt8, expected: UInt8, actual: Int)
	case unexpectedSize(optionID: UInt8, size: UInt8)
	case unknownID(UInt8)
}
