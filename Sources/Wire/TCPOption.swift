// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Decoded TCP metadata, independent of the packet's storage. Connection policy
/// (SYN-only options, scale limits, sequence validity) belongs to the TCP stack.
package enum TCPOption: Equatable, Sendable {
	case noop
	case maximumSegmentSize(UInt16)
	case windowScale(UInt8)
	case selectiveAcknowledgmentPermitted
	case selectiveAcknowledgment(TCPSelectiveAcknowledgment)
	case timestamp(value: UInt32, echo: UInt32)
}
