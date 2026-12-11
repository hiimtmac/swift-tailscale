// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Counters of traffic a node discarded, for monitoring.
public struct NodeStatistics: Sendable, Equatable {
	/// Packets from peers that the node's userspace network stack dropped because
	/// 1,024 were already waiting for it. A rising count means peers send faster
	/// than the stack processes them. Packets the packet filter rejects are not
	/// counted.
	public internal(set) var droppedInboundPackets: UInt64

	package init(droppedInboundPackets: UInt64 = 0) {
		self.droppedInboundPackets = droppedInboundPackets
	}
}
