// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Keepalive timing for an idle connection (N14). Whole seconds rather than
/// `Duration`, as for the other `NetstackConfiguration` timers.
package struct TCPKeepalive: Sendable, Equatable {
	/// Idle time with nothing outstanding before the first probe.
	package var idleSeconds: UInt32
	/// Time between unanswered probes.
	package var intervalSeconds: UInt32
	/// Unanswered probes after which the connection fails with `timedOut`.
	package var count: UInt8

	package init(idleSeconds: UInt32, intervalSeconds: UInt32, count: UInt8) {
		self.idleSeconds = idleSeconds
		self.intervalSeconds = intervalSeconds
		self.count = count
	}

	/// gVisor's defaults, which Go's netstack enables on every forwarded TCP
	/// connection (`wgengine/netstack/netstack.go`, `SetKeepAlive`): two hours
	/// idle, then nine probes 75 seconds apart, as on Linux.
	package static var goNetstack: Self { Self(idleSeconds: 7200, intervalSeconds: 75, count: 9) }
}
