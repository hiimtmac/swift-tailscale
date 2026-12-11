// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

@testable import ControlNative
// ts_control::{control_dialer,dial_plan} b44db0da has no upstream unit tests.
import Testing

@testable import Control

@Suite("Control dial candidates")
struct ControlDialerTests {
	@Test("Priority, start delay, one attempt per candidate and DNS fallback")
	func candidates() async throws {
		let clock = ControlManualClock()
		let dialer = ControlDialer(clock: clock)
		var plan = ControlDialPlan()
		var low = ControlIPCandidate()
		low.ip = try IPAddressText("127.0.0.1")
		low.priority = 1
		low.dialTimeoutSec = 2
		var high = low
		high.ip = try IPAddressText("127.0.0.2")
		high.priority = 5
		high.dialStartDelaySec = 1
		var proxy = low
		proxy.aceHost = "proxy.example"
		proxy.priority = 10
		plan.candidates = [low, high, proxy]
		#expect(await dialer.update(plan))
		#expect(await dialer.next()?.ip == low.ip)
		#expect(await dialer.next() == nil)
		await clock.advance(by: .seconds(1))
		#expect(await dialer.next()?.ip == high.ip)
		#expect(await dialer.next() == nil)
		#expect(await !dialer.update(plan))
		#expect(await dialer.next() == nil)
	}

	@Test(
		"Available candidates are sorted by descending priority; changed plans retain attempted slots"
	)
	func ordering() async throws {
		let clock = ControlManualClock()
		let dialer = ControlDialer(clock: clock)
		var low = ControlIPCandidate()
		low.ip = try IPAddressText("127.0.0.1")
		var high = low
		high.ip = try IPAddressText("127.0.0.2")
		high.priority = 999
		var plan = ControlDialPlan()
		plan.candidates = [low, high]
		_ = await dialer.update(plan)
		#expect(await dialer.next()?.ip == high.ip)
		plan.candidates[1].ip = try IPAddressText("127.0.0.3")
		#expect(await dialer.update(plan))
		// Preserve the selected Rust attempted-index behavior across plan changes.
		#expect(await dialer.next()?.ip == low.ip)
		#expect(await dialer.next() == nil)
	}

	@Test("Timeouts and delays beyond Go's Duration range drop the candidate")
	func oversizedSeconds() async throws {
		let dialer = ControlDialer(clock: ControlManualClock())
		var valid = ControlIPCandidate()
		valid.ip = try IPAddressText("127.0.0.1")
		valid.dialTimeoutSec = 5
		var timeout = valid
		timeout.ip = try IPAddressText("127.0.0.2")
		timeout.priority = 10
		timeout.dialTimeoutSec = 9.2233720368547e18
		var delay = timeout
		delay.ip = try IPAddressText("127.0.0.3")
		delay.dialTimeoutSec = 5
		delay.dialStartDelaySec = 1e10
		var plan = ControlDialPlan()
		plan.candidates = [valid, timeout, delay]
		#expect(await dialer.update(plan))
		#expect(await dialer.next()?.ip == valid.ip)
		#expect(await dialer.next() == nil)
	}
}
