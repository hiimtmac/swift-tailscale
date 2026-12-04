// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Go's control retry schedule: after the nth consecutive failure wait n² × 10 ms,
/// capped at 30 s, scaled by a uniform 0.5–1.5 jitter. It never gives up; the
/// lifecycle resets the count when a session delivers a complete network map.
/// Rust's supervisor instead allowed five immediate restarts and then failed the
/// node; reference difference CL1, described in <doc:ReconnectLifecycle>.
enum ControlBackoff {
	static let maximum = Duration.seconds(30)

	/// `jitter` is uniform in `0..<1`, as Go's `rand.Float64()`.
	static func delay(
		afterFailures failures: Int,
		jitter: Double
	) -> Duration {
		let squared = Double(failures) * Double(failures)
		let base = min(squared * 0.010, Double(maximum.components.seconds))
		return .seconds(base * (jitter + 0.5))
	}

	static let goSchedule: @Sendable (Int) -> Duration = { failures in
		delay(afterFailures: failures, jitter: .random(in: 0..<1))
	}
}
