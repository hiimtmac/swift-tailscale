// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import RuntimeSupport
package import Transport

/// Rust records local sends and tunnel responses, including timer output.
/// Plaintext reception alone does not refresh this map.
package struct PeerActivity<C: Clock<Duration>>: Sendable {
	private let clock: C
	private var lastTraffic: [PeerID: C.Instant] = [:]
	package private(set) var revision: UInt64 = 0
	package private(set) var nextDispatchRange: TimeRange<C.Instant>?

	package init(clock: C) {
		self.clock = clock
	}

	package var peers: Set<PeerID> { Set(lastTraffic.keys) }

	package mutating func record(_ peer: PeerID) {
		if lastTraffic.updateValue(clock.now, forKey: peer) == nil { revision += 1 }
		schedule()
	}

	package mutating func remove(_ peer: PeerID) {
		if lastTraffic.removeValue(forKey: peer) != nil { revision += 1 }
		if lastTraffic.isEmpty { nextDispatchRange = nil }
	}

	package mutating func dispatch() {
		guard let range = nextDispatchRange, range.start <= clock.now else { return }
		let now = clock.now
		let expired = lastTraffic.compactMap { peer, instant in
			// Rust's PEER_EXPIRATION.
			instant.duration(to: now) >= .seconds(45) ? peer : nil
		}
		for peer in expired { lastTraffic.removeValue(forKey: peer) }
		if !expired.isEmpty { revision += 1 }
		nextDispatchRange = nil
		schedule()
	}

	private mutating func schedule() {
		guard nextDispatchRange == nil, !lastTraffic.isEmpty else { return }
		let now = clock.now
		// Rust sweeps 10 s later, give or take 2.5 s.
		nextDispatchRange = TimeRange(
			start: now.advanced(by: .milliseconds(7500)),
			end: now.advanced(by: .milliseconds(12500))
		)
	}
}
