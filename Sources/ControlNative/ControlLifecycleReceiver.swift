// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control

/// Records consumer termination across the Sendable callback boundary, and
/// applies local key expiry before each delivery (<doc:NodeKeyExpiry>).
///
/// Go's backend flags expired peers in every network map and re-delivers the
/// current map from a timer 10 seconds after the next key expires. Here the
/// timer is `runExpiry(clock:)`, a child of the lifecycle's whole run, so it
/// keeps running between control sessions. Map updates and timer re-deliveries
/// take turns, so a re-delivered map cannot overtake a newer one.
actor ControlLifecycleReceiver {
	/// Go's `handleNetmapExpiry` fires this long after the next expiry.
	static var expiryGrace: Duration { .seconds(10) }

	/// The session's first map replaces whatever the consumer holds.
	private var initial = true
	private(set) var stopped = false
	/// A complete network map reached the consumer; the session made progress.
	private(set) var delivered = false
	/// Control-clock offset, kept across sessions as Go's backend-owned expiry
	/// manager does; the next session's first map usually refreshes it.
	private(set) var expiry: PeerExpiry
	let onUpdate: @Sendable (ControlLifecycleUpdate) async -> Bool
	private let unixTime: @Sendable () -> Duration
	/// The latest complete map as control merged it, before expiry flagging.
	private var latest: NetmapSnapshot?
	/// Changes whenever a map is delivered; a timer armed for an older one is stale.
	private var generation: UInt64 = 0
	/// Unix time of the next expiry re-delivery, with its map generation.
	private var scheduled: (generation: UInt64, at: Duration)?
	private var expiryWake: AsyncStream<Void>.Continuation?
	private var delivering = false
	private(set) var waiting: [CheckedContinuation<Void, Never>] = []

	init(
		expiry: PeerExpiry = PeerExpiry(),
		unixTime: @escaping @Sendable () -> Duration,
		onUpdate: @escaping @Sendable (ControlLifecycleUpdate) async -> Bool
	) {
		self.expiry = expiry
		self.unixTime = unixTime
		self.onUpdate = onUpdate
	}

	/// A new control session starts: its first map replaces the previous one.
	/// The latest map stays, so the timer re-delivers it until then.
	func beginSession() {
		initial = true
		delivered = false
	}

	func receive(
		_ response: MapResponse,
		_ snapshot: NetmapSnapshot
	) async -> Bool {
		guard !Task.isCancelled, !stopped else { return false }
		if let controlTime = response.controlTime {
			expiry.observe(controlTime: controlTime, localNow: unixTime())
		}
		// An early keepalive must not clear working state before a complete map.
		guard snapshot.node != nil else { return true }
		await takeTurn()
		defer { endTurn() }
		guard !stopped else { return false }
		let replacement = initial
		initial = false
		delivered = true
		latest = snapshot
		// A keepalive leaves the map, and so its schedule, unchanged.
		let reschedule = replacement || !response.keepAlive
		let keepReading = await deliver(response, replacement: replacement, reschedule: reschedule)
		if !keepReading { stopped = true }
		return keepReading && !Task.isCancelled
	}

	/// Re-delivers the latest map when its next key expiry passes, until cancelled.
	func runExpiry<C: Clock<Duration>>(clock: C) async {
		defer {
			expiryWake?.finish()
			expiryWake = nil
		}
		while !Task.isCancelled, !stopped {
			// Installed before reading the schedule: a later change finishes this stream.
			let (changes, wake) = AsyncStream<Void>.makeStream()
			expiryWake = wake
			let target = scheduled
			let delay = target.map { $0.at - unixTime() }
			let fired = await withTaskGroup(of: Bool.self) { group in
				group.addTask {
					var iterator = changes.makeAsyncIterator()
					_ = await iterator.next()
					return false
				}
				if let delay {
					group.addTask {
						do {
							try await clock.sleep(for: max(delay, .zero))
							return true
						} catch {
							return false
						}
					}
				}
				defer { group.cancelAll() }
				return await group.next() ?? false
			}
			if fired, let target { await expire(generation: target.generation) }
		}
	}

	/// Go's `handleNetmapExpiry`: deliver the current map again, flagged at the
	/// current time, unless a newer map arrived meanwhile.
	private func expire(generation armed: UInt64) async {
		await takeTurn()
		defer { endTurn() }
		guard !Task.isCancelled, !stopped, armed == generation else { return }
		// The fired time is spent: the delivery below must arm the next one.
		scheduled = nil
		let keepReading = await deliver(MapResponse(), replacement: false, reschedule: true)
		// A consumer that ends during cancellation is shutting down, not stopping the session.
		if !keepReading, !Task.isCancelled { stopped = true }
	}

	private func deliver(
		_ response: MapResponse,
		replacement: Bool,
		reschedule: Bool
	) async -> Bool {
		guard let latest else { return true }
		let now = unixTime()
		var snapshot = latest
		let next = expiry.flagExpiredPeers(in: &snapshot, localNow: now)
		// Most maps leave the next expiry unchanged; the armed timer then still
		// fires at the right time and delivers whatever map is latest. Re-arming it
		// rebuilt the timer's task group on every delivery.
		if reschedule {
			let at = next.map { $0 + Self.expiryGrace }
			if at != scheduled?.at {
				generation += 1
				scheduled = at.map { (generation, $0) }
				expiryWake?.finish()
			}
		}
		return await onUpdate(
			ControlLifecycleUpdate(
				response: response,
				snapshot: snapshot,
				replacesPrevious: replacement
			)
		)
	}

	/// Actor isolation alone does not serialize deliveries across the consumer's
	/// await. The map reader and the expiry timer are the only two callers.
	private func takeTurn() async {
		guard delivering else {
			delivering = true
			return
		}
		await withCheckedContinuation { waiting.append($0) }
	}

	private func endTurn() {
		if waiting.isEmpty {
			delivering = false
		} else {
			waiting.removeFirst().resume()
		}
	}
}
