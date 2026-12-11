// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// The default routes a runtime installed toward its selected exit node: a
/// route counts only while the peer has a relay or direct path, so packets
/// can leave. Source ownership does not need a path.
package struct ExitRouteState: Sendable, Equatable {
	/// The selected exit node's stable ID, or nil when none is selected.
	package var stableID: String?
	package var ipv4 = false
	package var ipv6 = false

	package init(stableID: String? = nil, ipv4: Bool = false, ipv6: Bool = false) {
		self.stableID = stableID
		self.ipv4 = ipv4
		self.ipv6 = ipv6
	}
}

extension PeerRuntime {
	/// Delivers the current exit-route state, then each change, until the
	/// runtime stops or the caller is cancelled. A slow consumer sees only the
	/// latest state.
	package func observeExitRoute(_ consume: @Sendable (ExitRouteState) async -> Void) async {
		guard !stopped, !Task.isCancelled else { return }
		let id = allocateWaiter()
		let (stream, continuation) = AsyncStream<ExitRouteState>.makeStream(bufferingPolicy: .bufferingNewest(1))
		exitRouteObservers[id] = continuation
		continuation.yield(exitRoute)
		defer { exitRouteObservers.removeValue(forKey: id)?.finish() }
		for await state in stream {
			guard !Task.isCancelled else { break }
			await consume(state)
		}
	}

	var exitRouteObserverCount: Int { exitRouteObservers.count }

	func publishExitRoute(_ state: ExitRouteState) {
		guard state != exitRoute else { return }
		exitRoute = state
		for continuation in exitRouteObservers.values { continuation.yield(state) }
	}
}
