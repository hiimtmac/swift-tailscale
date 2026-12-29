// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Go v1.106.3 `ipn/ipnlocal/tailnet-lock.go`: tkaSyncIfNeeded and tkaSyncLocked.

/// What control answers when a node needs to turn its lock on or off.
package struct LockBootstrap: Sendable {
	package var genesis: [UInt8]
	package var disablementSecret: [UInt8]

	package init(
		genesis: [UInt8],
		disablementSecret: [UInt8]
	) {
		self.genesis = genesis
		self.disablementSecret = disablementSecret
	}
}

/// The three requests a node sends control about its lock.
package protocol LockControl: Sendable {
	func bootstrap(head: AUMHash?) async throws(LockSyncError) -> LockBootstrap
	/// Returns control's own offer, and updates it believes this node lacks.
	func exchange(_ offer: LockOffer) async throws(LockSyncError) -> (offer: LockOffer, missing: [[UInt8]])
	/// Returns control's head after it applied `updates`.
	func send(
		_ updates: [AUM],
		head: AUMHash
	) async throws(LockSyncError) -> AUMHash
}

package enum LockSyncError: Error, Equatable {
	/// Control did not answer; the next network map tries again.
	case unavailable
	case cancelled
	case invalid(TailnetLockError)
	/// Control says the lock is off but did not prove it, so it stays on.
	case disablementRejected
}

extension LockStore {
	/// Brings this copy up to date after a network map that says the tailnet is
	/// (`isLocked`) and names control's `head`.
	///
	/// An error can leave verified updates applied, as in Go: save and use the store
	/// even when this throws. Go also continues after a rejected disablement; here
	/// that error is thrown last.
	package mutating func synchronize(
		isLocked: Bool,
		head controlHead: AUMHash?,
		with control: some LockControl,
		now: Int64
	) async throws(LockSyncError) {
		var isNew = false
		var isRejected = false
		if (authority != nil) != isLocked {
			// Both directions need the server's answer: the first update, or the secret.
			let reply = try await control.bootstrap(head: authority?.head)
			if isLocked {
				try invalidating { store throws(TailnetLockError) in
					try store.bootstrap(AUM(serialized: reply.genesis.span), now: now)
				}
				isNew = true
			} else {
				if disable(secret: reply.disablementSecret) { return }
				isRejected = true
			}
		}
		// A new node reports its head even when it is already current.
		if let authority, isNew || authority.head != controlHead {
			try await exchange(with: control, now: now)
			try invalidating { store throws(TailnetLockError) in try store.compact(now: now) }
		}
		if isRejected { throw .disablementRejected }
	}

	private mutating func exchange(
		with control: some LockControl,
		now: Int64
	) async throws(LockSyncError) {
		guard let authority else { return }
		let offer = authority.offer
		let reply = try await control.exchange(offer)
		guard reply.offer.head != offer.head else { return }
		// Computed first, so updates outside the new active chain are still sent.
		var missing: [AUM] = []
		try invalidating { store throws(TailnetLockError) in
			missing = try authority.missingUpdates(for: reply.offer)
			guard !reply.missing.isEmpty else { return }
			var updates: [AUM] = []
			for bytes in reply.missing { updates.append(try AUM(serialized: bytes.span)) }
			try store.inform(updates, now: now)
		}
		guard let head = self.authority?.head else { return }
		// Sent even without updates, so control learns this node's head. A different
		// head in the answer is not an error: the next map starts another exchange.
		_ = try await control.send(missing, head: head)
	}

	private mutating func invalidating(
		_ body: (inout Self) throws(TailnetLockError) -> Void
	) throws(LockSyncError) {
		do {
			try body(&self)
		} catch {
			throw .invalid(error)
		}
	}
}
