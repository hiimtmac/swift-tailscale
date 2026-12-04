// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Adapted from tailscale-rs v0.6.1 ts_tunnel/src/time.rs.
import Testing

@testable import Tunnel

@Suite("ts_tunnel::time::test")
struct TimestampTests {
	@Test("tai64n")
	func timestamp() {
		let epoch = TAI64N(unixTime: .zero)
		expectTunnel(epoch.seconds == 0x4000_0000_0000_000a)
		expectTunnel(epoch.nanoseconds == 0)
		let delta = Duration.seconds(2) + .milliseconds(200) + .nanoseconds(400)
		let after = TAI64N(unixTime: delta)
		expectTunnel(after.seconds == epoch.seconds + 2)
		expectTunnel(after.nanoseconds == 184_549_376)
		let before = TAI64N(unixTime: .zero - delta)
		expectTunnel(before.seconds == epoch.seconds - 3)
		expectTunnel(before.nanoseconds == 788_529_152)
		expectTunnel(before < epoch && epoch < after)
	}

	@Test("tai64n_clamp")
	func clamp() {
		let now = TAI64N(unixTime: .seconds(1_700_000_000))
		expectTunnel(now.clamped(after: now) > now)
		let epoch = TAI64N(unixTime: .zero)
		let later = epoch.clamped(after: epoch)
		expectTunnel(epoch.seconds == later.seconds)
		expectTunnel(later.nanoseconds == 0x0100_0000)
		expectTunnel(now.clamped(after: epoch) == now)
	}

	@Test("tai64n_clock")
	func clock() {
		var clock = TAI64NClock()
		let first = clock.next(unixTime: .seconds(1_700_000_000))
		expectTunnel(first < clock.next(unixTime: .seconds(1_700_000_000)))
	}

	@Test("tai64n_clock_rollback")
	func rollback() {
		var clock = TAI64NClock()
		let now = Duration.seconds(1_700_000_000)
		let first = clock.next(unixTime: now)
		let second = clock.next(unixTime: now - .seconds(3600))
		let third = clock.next(unixTime: now - .seconds(3590))
		let fourth = clock.next(unixTime: now + .seconds(1))
		expectTunnel(first < second && second < third && third < fourth)
	}

	@Test("Wire bytes preserve arbitrary peer timestamps and UInt32 carry")
	func wire() {
		let original = TAI64N(seconds: 42, nanoseconds: 0xff00_0000)
		let decoded = TAI64N(bytes: original.bytes)
		expectTunnel(decoded == original)
		expectTunnel(decoded.clamped(after: original) == TAI64N(seconds: 43, nanoseconds: 0))
		expectTunnel(TAI64N(unixTime: .seconds(-2)).seconds == 0x4000_0000_0000_0008)
	}
}
