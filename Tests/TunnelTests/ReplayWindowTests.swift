// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Adapted from tailscale-rs v0.6.1 ts_tunnel/src/replay.rs.
// Go receive-policy expectations; Rust paths retained.
import Testing

@testable import Tunnel

@Suite("ts_tunnel::replay::tests")
struct ReplayWindowTests {
	private func accept(
		_ counter: UInt64,
		in window: inout ReplayWindow
	) -> Bool {
		guard window.check(counter) else { return false }
		window.set(counter)
		return true
	}

	private func received(
		_ window: inout ReplayWindow,
		latest: UInt64
	) -> Int {
		let first = latest >= 8128 ? latest - 8128 : 0
		var count = 0
		for counter in first...latest { if !window.check(counter) { count += 1 } }
		return count
	}

	@Test("just_advance")
	func justAdvance() {
		var window = ReplayWindow()
		for counter: UInt64 in 0..<600 {
			expectTunnel(accept(counter, in: &window))
			expectTunnel(received(&window, latest: counter) == min(Int(counter + 1), 8129))
		}
	}

	@Test("out_of_order")
	func outOfOrder() {
		var window = ReplayWindow()
		expectTunnel(accept(500, in: &window))
		// Approved Go-over-Rust difference: 100 is still inside Go's larger window.
		expectTunnel(!window.check(500) && window.check(100))
		expectTunnel(received(&window, latest: 500) == 1)
		for (i, counter) in (UInt64(400)..<450).reversed().enumerated() {
			expectTunnel(accept(counter, in: &window))
			expectTunnel(received(&window, latest: 500) == i + 2)
		}
		for (i, counter) in (UInt64(451)..<500).enumerated() {
			expectTunnel(accept(counter, in: &window))
			expectTunnel(received(&window, latest: 500) == i + 52)
		}
	}

	@Test("any_order")
	func anyOrder() {
		// Reproducible version of proptest's 0..<1000 counters / 0..<2000 lengths.
		for seed: UInt64 in 0..<128 {
			var random = seed
			var seen: Set<UInt64> = []
			var latest: UInt64 = 0
			var window = ReplayWindow()
			for _ in 0..<(Int(seed * 37) % 2000) {
				random = random &* 6_364_136_223_846_793_005 &+ 1
				let counter = (random >> 32) % 1000
				let first = latest >= 8128 ? latest - 8128 : 0
				let expected = counter >= first && !seen.contains(counter)
				expectTunnel(accept(counter, in: &window) == expected)
				if expected {
					seen.insert(counter)
					latest = max(latest, counter)
				}
			}
		}
	}

	@Test("Word boundaries and the Go receive limit")
	func boundaries() {
		for latest: UInt64 in [0, 63, 64, 191, 192, 255, 256, 511, 512, 8128, 8129, 8192] {
			var window = ReplayWindow()
			expectTunnel(window.check(0) && window.check(latest))
			window.set(latest)
			expectTunnel(!window.check(latest))
			let first = latest >= 8128 ? latest - 8128 : 0
			if first != latest {
				expectTunnel(window.check(first))
				window.set(first)
				expectTunnel(!window.check(first))
			}
			if first > 0 { expectTunnel(!window.check(first - 1)) }
		}
		var empty = ReplayWindow()
		expectTunnel(!empty.check(UInt64.max))
	}
}
