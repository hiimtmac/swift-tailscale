// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// A received sequence interval: the right edge is exclusive. Decoding preserves
/// all bit patterns, including wrapped and reversed edges, for the TCP consumer.
package struct TCPAcknowledgmentBlock: Equatable, Sendable {
	package let leftEdge: UInt32
	package let rightEdge: UInt32

	package init(
		leftEdge: UInt32,
		rightEdge: UInt32
	) {
		self.leftEdge = leftEdge
		self.rightEdge = rightEdge
	}
}
