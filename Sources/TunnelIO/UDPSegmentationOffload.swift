// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NIOCore
import Synchronization

/// Shared production policy, injectable so recovery tests cannot disable GSO
/// for unrelated sockets or silently stop exercising segmentation.
package final class UDPSegmentationOffload: Sendable {
	package static let shared = UDPSegmentationOffload(enabled: System.supportsUDPSegmentationOffload)
	private let available: Atomic<Bool>
	// No other storage is published by this flag, so relaxed ordering suffices.
	package var enabled: Bool { available.load(ordering: .relaxed) }

	package init(enabled: Bool) {
		available = Atomic(enabled)
	}

	func disable() {
		available.store(false, ordering: .relaxed)
	}
}
