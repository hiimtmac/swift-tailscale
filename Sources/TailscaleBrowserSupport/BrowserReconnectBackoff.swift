// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Reconnect pacing for browser control and relays. The native Kameo policy allows
/// five immediate restarts and then fails its owner. Offline, a browser fails those
/// attempts at once and would lose the whole node after a brief outage. Browser
/// reconnects therefore wait with exponential, jittered delays and never end the
/// node. A connection that stayed up for `healthyUptime` restarts the sequence.
struct BrowserReconnectBackoff {
	static let initialDelay: Duration = .milliseconds(250)
	static let maximumDelay: Duration = .seconds(30)
	static let healthyUptime: Duration = .seconds(10)

	private(set) var consecutiveFailures = 0

	/// `uptime` is how long the ended connection was established, zero if it never
	/// connected. `jitter` scales the delay and is clamped to 0.8...1.2.
	mutating func delay(afterUptime uptime: Duration, jitter: Double) -> Duration {
		if uptime >= Self.healthyUptime { consecutiveFailures = 0 }
		defer { consecutiveFailures += 1 }
		// A single interruption reconnects at once, as before.
		guard consecutiveFailures > 0 else { return .zero }
		let doubled = Self.initialDelay * (1 << min(consecutiveFailures - 1, 16))
		return min(Self.maximumDelay, min(Self.maximumDelay, doubled) * min(1.2, max(0.8, jitter)))
	}
}
