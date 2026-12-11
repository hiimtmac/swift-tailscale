// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

@testable import ControlNative
// Ported from tailscale.com v1.104.5 util/backoff/backoff.go behavior.
import Testing

@Suite("Control retry backoff")
struct ControlBackoffTests {
	@Test("Delays grow as n² × 10 ms with a 0.5–1.5 jitter factor")
	func schedule() {
		#expect(ControlBackoff.delay(afterFailures: 1, jitter: 0.5) == .milliseconds(10))
		#expect(ControlBackoff.delay(afterFailures: 2, jitter: 0.5) == .milliseconds(40))
		#expect(ControlBackoff.delay(afterFailures: 3, jitter: 0.5) == .milliseconds(90))
		#expect(ControlBackoff.delay(afterFailures: 1, jitter: 0) == .milliseconds(5))
		#expect(ControlBackoff.delay(afterFailures: 2, jitter: 0.999) < .milliseconds(60))
	}

	@Test("The cap of 30 s applies before jitter and never gives up", arguments: [55, 1_000, Int(Int32.max)])
	func cap(failures: Int) {
		#expect(ControlBackoff.delay(afterFailures: failures, jitter: 0.5) == .seconds(30))
		#expect(ControlBackoff.delay(afterFailures: failures, jitter: 0) == .seconds(15))
	}
}
