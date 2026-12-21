// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Go v1.106.3 ipn/ipnlocal/local.go: `setControlClientStatusLocked` sets `keyExpired`
// from each network map and unblocks the engine when the key is extended;
// `enterStateLocked(NeedsLogin)` reconfigures the engine empty. tailscale-rs has
// no counterpart.
import Control
import ControlNative

/// Whether this node's own key has expired, after Go's backend `keyExpired`.
///
/// Go compares the self node's `KeyExpiry` with the local clock, not control's,
/// and a zero expiry never expires. While the key is expired, the node keeps
/// its control and relay connections and its stored network map, so names and
/// peers still answer queries, but the dataplane gets no peers, filter rules or
/// capability grants. A later map whose key is extended restores it.
struct SelfKeyExpiry: Sendable {
	/// A transition the node publishes as its authorization.
	enum Change: Equatable {
		case expired
		/// Control extended the key: `approved` is the self node's machine authorization.
		case extended(approved: Bool)
	}

	private(set) var expired = false

	/// Go's `!SelfKeyExpiry().IsZero() && SelfKeyExpiry().Before(now)`.
	static func isExpired(
		_ node: Control::Node,
		unixTime: Duration
	) -> Bool {
		guard let expiry = node.keyExpiry.unixTime else { return false }
		return expiry < unixTime
	}

	/// Applies one delivered map. Returns the update the node's own state uses,
	/// the update the dataplane uses, and the transition to publish, if any.
	/// A map without a self node changes nothing.
	mutating func apply(
		_ update: ControlLifecycleUpdate,
		unixTime: Duration
	) -> (node: ControlLifecycleUpdate, dataplane: ControlLifecycleUpdate, change: Change?) {
		guard let local = update.snapshot.node else { return (update, update, nil) }
		let now = Self.isExpired(local, unixTime: unixTime)
		let change: Change? =
			switch (expired, now) {
			case (false, true): .expired
			case (true, false): .extended(approved: local.machineAuthorized)
			default: nil
			}
		expired = now
		guard now else { return (update, update, change) }
		var visible = update.snapshot
		visible.markSelfExpired()
		var dataplane = visible
		dataplane.removeTailnetAccess()
		return (update.replacing(snapshot: visible), update.replacing(snapshot: dataplane), change)
	}
}
