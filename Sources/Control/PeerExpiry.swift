// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Go v1.106.3 ipn/ipnlocal/expiry.go (`expiryManager`); tailscale-rs has no counterpart.
import Keys

/// Local node-key expiry for peers, after Go's `expiryManager`. Control marks an
/// expired peer itself, but a node must not depend on that: a peer whose
/// `KeyExpiry` has passed on control's clock is flagged here as well. Times are
/// durations since the Unix epoch, the convention of the node's injected wall time.
/// ControlNative's lifecycle applies it; its NodeKeyExpiry article has the design.
package struct PeerExpiry: Sendable, Equatable {
	/// Go's `flagExpiredPeersEpoch` (2023-01-10): a skew-adjusted time before it
	/// means control sent a bad `ControlTime`, so nothing is flagged or scheduled.
	package static let epoch = Duration.seconds(1_673_373_066)
	/// Go's `minClockDelta`: smaller differences from control's clock are ignored.
	package static let minimumClockDelta = Duration.seconds(60)
	/// Go's floor for an expiry that local clock skew would place in the past.
	package static let skewedExpiryDelay = Duration.seconds(30)

	/// Control's time minus local time, as Go's `clockDelta`; zero within a minute.
	package private(set) var clockDelta = Duration.zero

	package init() {}

	/// Records a `MapResponse.ControlTime`, as Go's `onControlTime`. Go publishes
	/// only a present, nonzero control time.
	package mutating func observe(
		controlTime: ControlTimestamp,
		localNow: Duration
	) {
		guard let control = controlTime.unixTime else { return }
		let delta = control - localNow
		clockDelta = (delta < .zero ? .zero - delta : delta) > Self.minimumClockDelta ? delta : .zero
	}

	/// Go's `ControlNow`: the estimated current time on control.
	package func controlNow(localNow: Duration) -> Duration {
		localNow + clockDelta
	}

	/// Marks every peer whose key expired on control's clock, as Go's
	/// `flagExpiredPeers`, and returns when the next key expires, as Go's
	/// `nextPeerExpiry` then computes from the flagged map.
	///
	/// A marked peer has `Expired` set, its endpoints and home DERP region
	/// cleared, and Go's `[bad01]` key prefix, so nothing can use the key. Peers
	/// control already marked expired, and keys that never expire, are kept.
	///
	/// The result is the soonest future expiry, self included, or nil when none
	/// remains. One that local skew puts in the past becomes
	/// `localNow + skewedExpiryDelay`, so a timer never fires at once. Both run in
	/// one pass, so each expiry is parsed once per map.
	@discardableResult
	package func flagExpiredPeers(
		in snapshot: inout NetmapSnapshot,
		localNow: Duration
	) -> Duration? {
		let now = controlNow(localNow: localNow)
		guard now >= Self.epoch else { return nil }
		var expired: [Int64] = []
		var next: Duration?
		func consider(_ expiry: Duration) {
			if next.map({ expiry < $0 }) ?? true { next = expiry }
		}
		for (id, peer) in snapshot.peers where !peer.expired {
			guard let expiry = peer.keyExpiry.unixTime else { continue }
			// Go flags a key that is not after now, then skips it as expired.
			if expiry <= now { expired.append(id) } else { consider(expiry) }
		}
		// Collected first, so an ordinary map leaves the shared peer storage uncopied.
		for id in expired { snapshot.peers[id]?.markExpired() }
		if let expiry = snapshot.node?.keyExpiry.unixTime, expiry >= now { consider(expiry) }
		guard let next else { return nil }
		return next < localNow ? localNow + Self.skewedExpiryDelay : next
	}
}

extension Node {
	/// Go's `badOldPrefix`: these leading key bytes encode as `[bad01]`.
	private static let expiredKeyPrefix: [UInt8] = [109, 167, 116, 213, 215, 116]

	fileprivate mutating func markExpired() {
		expired = true
		endpoints = []
		homeDerp = 0
		key = NodePublicKey(bytes: Self.expiredKey(key))
	}

	private static func expiredKey(_ key: borrowing NodePublicKey) -> InlineArray<32, UInt8> {
		let bytes = key.bytes
		return InlineArray { index in
			index < expiredKeyPrefix.count ? expiredKeyPrefix[index] : bytes[index]
		}
	}
}
