// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Synchronization

/// Control's UDP offload switches for one node (U6): Go's `controlknobs`
/// `DisableUDPGRO`, `DisableUDPGSO` and `NeverGSOEqualTail`, which mitigate
/// Linux kernel offload regressions without a client release.
package struct UDPOffloadSwitches: Sendable, Equatable {
	/// Keep kernel receive aggregation (`UDP_GRO`) off.
	package var disablesReceiveAggregation: Bool
	/// Send every packet as its own datagram even where the kernel segments.
	package var disablesSegmentation: Bool
	/// End each run of equal-length segments with a 1-byte datagram, which
	/// WireGuard drops as too short: some kernels corrupt GSO batches whose
	/// segments are all the same length.
	package var appendsSentinelTail: Bool

	package init(
		disablesReceiveAggregation: Bool = false,
		disablesSegmentation: Bool = false,
		appendsSentinelTail: Bool = false
	) {
		self.disablesReceiveAggregation = disablesReceiveAggregation
		self.disablesSegmentation = disablesSegmentation
		self.appendsSentinelTail = appendsSentinelTail
	}
}

/// One node's current switches, shared by its sockets and senders. Control
/// changes them; each send and each socket bind reads them.
package final class UDPOffloadControl: Sendable {
	// The flags publish no other storage, so relaxed ordering suffices.
	private let receiveAggregation = Atomic(false)
	private let segmentation = Atomic(false)
	private let sentinelTail = Atomic(false)

	package init() {}

	package var switches: UDPOffloadSwitches {
		UDPOffloadSwitches(
			disablesReceiveAggregation: receiveAggregation.load(ordering: .relaxed),
			disablesSegmentation: segmentation.load(ordering: .relaxed),
			appendsSentinelTail: sentinelTail.load(ordering: .relaxed)
		)
	}

	/// Installs `switches` and reports whether receive aggregation changed,
	/// which open sockets then apply.
	@discardableResult
	package func update(_ switches: UDPOffloadSwitches) -> Bool {
		segmentation.store(switches.disablesSegmentation, ordering: .relaxed)
		sentinelTail.store(switches.appendsSentinelTail, ordering: .relaxed)
		return receiveAggregation.exchange(switches.disablesReceiveAggregation, ordering: .relaxed)
			!= switches.disablesReceiveAggregation
	}
}
