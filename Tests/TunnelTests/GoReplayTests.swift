// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from github.com/tailscale/wireguard-go
// v0.0.0-20260904160635-24b5b6917431/replay/replay_test.go (TestReplay).
// Go-over-Rust receive policy.
import Testing

@testable import Tunnel

@Suite("wireguard-go/replay")
struct GoReplayTests {
	private func check(
		_ counter: UInt64,
		_ expected: Bool,
		in window: inout ReplayWindow
	) {
		let accepted = window.check(counter)
		#expect(accepted == expected, "counter: \(counter)")
		if accepted { window.set(counter) }
	}

	@Test("TestReplay")
	func replay() {
		let size: UInt64 = 8128
		let limit = size + 1
		let reject = UInt64.max - 8192
		var window = ReplayWindow()
		let cases: [(UInt64, Bool)] = [
			(0, true), (1, true), (1, false), (9, true), (8, true), (7, true), (7, false),
			(limit, true), (limit - 1, true), (limit - 1, false), (limit - 2, true),
			(2, true), (2, false), (limit + 16, true), (3, false), (limit + 16, false),
			(limit * 4, true), (limit * 4 - (limit - 1), true), (10, false),
			(limit * 4 - limit, false), (limit * 4 - (limit + 1), false),
			(limit * 4 - (limit - 2), true), (limit * 4 + 1 - limit, false), (0, false),
			(reject, false), (reject - 1, true), (reject, false), (reject - 1, false),
			(reject - 2, true), (reject + 1, false), (reject + 2, false),
			(reject - 2, false), (reject - 3, true), (0, false),
		]
		for (counter, expected) in cases { check(counter, expected, in: &window) }

		window = ReplayWindow()
		for counter in 1...size { check(counter, true, in: &window) }
		check(0, true, in: &window)
		check(0, false, in: &window)

		window = ReplayWindow()
		for counter in 2...(size + 1) { check(counter, true, in: &window) }
		check(1, true, in: &window)
		check(0, false, in: &window)

		window = ReplayWindow()
		for counter in (1...(size + 1)).reversed() { check(counter, true, in: &window) }

		window = ReplayWindow()
		for counter in (2...(size + 2)).reversed() { check(counter, true, in: &window) }
		check(0, false, in: &window)

		window = ReplayWindow()
		for counter in (1...size).reversed() { check(counter, true, in: &window) }
		check(size + 1, true, in: &window)
		check(0, false, in: &window)

		window = ReplayWindow()
		for counter in (1...size).reversed() { check(counter, true, in: &window) }
		check(0, true, in: &window)
		check(size + 1, true, in: &window)
	}

	@Test("Exact inclusive window edge across every bit position and full-ring jumps")
	func boundaries() {
		for base: UInt64 in [8192, 16_384, 1_000_000, UInt64.max - 8192 - 64] {
			for bit: UInt64 in 0..<64 {
				var window = ReplayWindow()
				let latest = base + bit
				check(latest, true, in: &window)
				check(latest - 8129, false, in: &window)
				check(latest - 8128, true, in: &window)
				check(latest - 8128, false, in: &window)
				check(latest, false, in: &window)
			}
		}
	}

	@Test("Receive cutoff is exclusive and rejecting overlimit counters preserves state")
	func cutoff() {
		let limit = UInt64.max - 8192
		var window = ReplayWindow()
		for counter in [limit, limit + 1, UInt64.max] { check(counter, false, in: &window) }
		check(0, true, in: &window)
		check(limit - 1, true, in: &window)
		check(limit - 1 - 8128, true, in: &window)
		check(limit - 1 - 8129, false, in: &window)
	}
}

extension GoReplayTests {
	@Test("Pinned Go differential decisions retain explicit Rust comparisons")
	func reference() {
		var window = ReplayWindow()
		var decisions = 0
		var rustComparisons = 0
		var intentionalDifferences = 0
		for line in GoReplayVectors.records.split(separator: "\n") {
			if line == "reset" {
				window = ReplayWindow()
				continue
			}
			let fields = line.split(separator: " ")
			let counter = UInt64(fields[0])!
			let expected = fields[1] == "1"
			let actual = window.check(counter)
			#expect(actual == expected, "counter: \(counter)")
			if actual { window.set(counter) }
			if fields[2] != "-" {
				rustComparisons += 1
				if fields[1] != fields[2] { intentionalDifferences += 1 }
			}
			decisions += 1
		}
		#expect(decisions == 9992)
		#expect(rustComparisons == 4096)
		#expect(intentionalDifferences == 1499)
	}
}
