// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
import TailnetLock

/// The node's copy of the tailnet's lock. It outlives control connections, so a
/// reconnect cannot replace the lock, but not the page: each new node trusts the
/// first update that control sends, as Go does without a state directory.
@MainActor
final class BrowserTailnetLock {
	private var enforcer = LockEnforcer()

	/// The head to report to control; empty without a lock.
	var head: String { enforcer.store.authority?.head.description ?? "" }

	/// Returns `snapshot` without the peers that the lock rejects. As in Go, a failed
	/// synchronization leaves the previous lock in force. Only the map reader calls
	/// this, so calls do not overlap.
	func apply(
		to snapshot: NetmapSnapshot,
		control: some LockControl,
		now: Int64
	) async -> NetmapSnapshot {
		// A copy, because an actor cannot lend its property across an await.
		var updated = enforcer
		do throws(LockSyncError) {
			try await updated.synchronize(with: control, for: snapshot, now: now)
		} catch {
			if error != .cancelled { BrowserCoreHost.provider.diagnose("Tailnet Lock could not be synchronized") }
		}
		enforcer = updated
		var snapshot = snapshot
		if enforcer.enforce(on: &snapshot) == .unverified {
			BrowserCoreHost.provider.diagnose("Tailnet Lock is on, but peers are not verified")
		}
		return snapshot
	}
}
