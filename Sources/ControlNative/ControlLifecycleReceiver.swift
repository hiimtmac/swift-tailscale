// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
/// Records consumer termination across the Sendable callback boundary.
actor ControlLifecycleReceiver {
	private var initial = true
	private(set) var stopped = false
	/// A complete network map reached the consumer; the session made progress.
	private(set) var delivered = false
	let onUpdate: @Sendable (ControlLifecycleUpdate) async -> Bool

	init(onUpdate: @escaping @Sendable (ControlLifecycleUpdate) async -> Bool) {
		self.onUpdate = onUpdate
	}

	func receive(
		_ response: MapResponse,
		_ snapshot: NetmapSnapshot
	) async -> Bool {
		guard !Task.isCancelled, !stopped else { return false }
		// An early keepalive must not clear working state before a complete map.
		guard snapshot.node != nil else { return true }
		let replacement = initial
		initial = false
		delivered = true
		let keepReading = await onUpdate(
			ControlLifecycleUpdate(
				response: response,
				snapshot: snapshot,
				replacesPrevious: replacement
			)
		)
		if !keepReading { stopped = true }
		return keepReading && !Task.isCancelled
	}
}
