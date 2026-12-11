// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Control

/// Retained across connections, like the Rust DialerActor. Nil means use DNS
/// (or the caller's explicit resolved-address override). ACE remains unsupported.
actor ControlDialer<C: Clock<Duration>> {
	struct Candidate: Equatable, Sendable {
		let ip: IPAddressText?
		let aceHost: String?
		let priority: Int64
		let delay: Duration
		let timeout: Duration
	}

	let clock: C
	private var changed: C.Instant
	private var candidates: [Candidate] = []
	private var attempted: Set<Int> = []

	init(clock: C) {
		self.clock = clock
		changed = clock.now
	}

	static var maximumSeconds: Double { Double(Int64.max) / 1e9 }

	@discardableResult
	func update(_ plan: ControlDialPlan) -> Bool {
		let next = plan.candidates.compactMap { value -> Candidate? in
			guard value.ip != nil || value.aceHost != nil,
				value.dialStartDelaySec.isFinite, value.dialTimeoutSec.isFinite,
				value.dialStartDelaySec >= 0, value.dialTimeoutSec >= 0,
				// Go's time.Duration range (about 292 years). Larger values would
				// trap converting the deadline instant for the clock's sleep.
				value.dialStartDelaySec < Self.maximumSeconds,
				value.dialTimeoutSec < Self.maximumSeconds
			else { return nil }
			return Candidate(
				ip: value.ip,
				aceHost: value.aceHost,
				priority: min(256, max(0, value.priority)),
				delay: .seconds(value.dialStartDelaySec),
				timeout: .seconds(value.dialTimeoutSec)
			)
		}.sorted { lhs, rhs in
			if lhs.priority != rhs.priority { return lhs.priority > rhs.priority }
			if lhs.delay != rhs.delay { return lhs.delay > rhs.delay }
			if lhs.timeout != rhs.timeout { return lhs.timeout > rhs.timeout }
			if (lhs.aceHost != nil) != (rhs.aceHost != nil) { return lhs.aceHost != nil }
			if lhs.ip != rhs.ip {
				guard let left = lhs.ip else { return false }
				guard let right = rhs.ip else { return true }
				return left > right
			}
			return (lhs.aceHost ?? "") > (rhs.aceHost ?? "")
		}
		guard next != candidates else { return false }
		candidates = next
		changed = clock.now
		// Rust retains attempted indices when replacing a plan; do not silently
		// change that behavior by clearing the set here.
		return true
	}

	func next() -> Candidate? {
		for (index, candidate) in candidates.enumerated() {
			guard !attempted.contains(index), candidate.aceHost == nil,
				changed.duration(to: clock.now) >= candidate.delay
			else { continue }
			attempted.insert(index)
			return candidate
		}
		return nil
	}
}
