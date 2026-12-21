// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Go v1.106.3 ipn/ipnlocal/local.go: `keyExpired` moves the backend to NeedsLogin
// and reconfigures the engine with empty WireGuard, router and DNS configurations.
import PacketFilter

extension NetmapSnapshot {
	/// Marks this node's own entry expired, so the guards that read it (DNS
	/// configuration among them) behave as Go's `keyExpired` does.
	package mutating func markSelfExpired() {
		node?.expired = true
	}

	/// Removes everything that reaches the tailnet: peers, packet filter rules and
	/// capability grants, as Go's empty engine configuration does. The self node,
	/// relay map and DNS configuration stay, so the node keeps its control and
	/// relay connections and recovers when control extends the key.
	package mutating func removeTailnetAccess() {
		peers = [:]
		packetFilter = MapFilter()
		capabilityGrants = PeerCapabilityGrants()
	}
}
