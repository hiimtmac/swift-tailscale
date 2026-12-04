// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package enum NetstackError: Error, Equatable {
	case bufferFull
	case cancelled
	case closed
	case alreadyStarted
	case concurrentReceive
	case invalidSocket
	case packetTooLarge
	case zeroBuffer
	case clockFailure
	case wrongIPVersion
	case unaddressable
	case invalidSocketState
	case connectionReset
	/// N14: the peer stopped acknowledging retransmissions, zero-window
	/// probes, a connection attempt or keepalives.
	case timedOut
}
