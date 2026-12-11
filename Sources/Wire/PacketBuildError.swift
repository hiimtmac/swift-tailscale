// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Construction errors are detected before any output bytes are appended.
package enum PacketBuildError: Error, Equatable, Sendable {
	case invalidIPv4OptionsLength(Int)
	case invalidTCPOptionsLength(Int)
	case invalidDSCP(UInt8)
	case invalidECN(UInt8)
	case invalidFragmentOffset(UInt16)
	case invalidFlowLabel(UInt32)
	case invalidPayloadLength(actual: Int, maximum: Int)
	case insufficientCapacity(required: Int, available: Int)
	case icmpv6InIPv4
}
