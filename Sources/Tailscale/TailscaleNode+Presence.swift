// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
import ControlNative
import Netstack

extension TailscaleNode {
	func receive(
		_ update: ControlLifecycleUpdate,
		stack: UserspaceStack,
		observedAt: Duration
	) {
		let response = update.response
		if update.replacesPrevious { certificateDNS = nil }
		if let dns = response.dnsConfig { certificateDNS = dns }
		var statuses: [Int64: NodeStatus] = [:]
		if !update.replacesPrevious, response.peers?.isEmpty != false {
			// Control retains Go's raw field merge. Rust's application presence
			// consumes deltas: old raw timestamps must not become new reports.
			statuses = peerInfos.mapValues(\.status)
			for peer in response.peersChanged ?? [] {
				statuses[peer.id] = NodeStatus(
					online: peer.online,
					lastSeen: peer.lastSeen?.text,
					observedAt: observedAt
				)
			}
			var changes: [Int64: NodeStatus] = [:]
			for (id, seen) in response.peerSeenChange.values {
				changes[id] = seen ? .offline(lastSeen: nil, observedAt: observedAt) : .unknown
			}
			for (id, online) in response.onlineChange.values {
				changes[id] = NodeStatus(online: online, lastSeen: nil, observedAt: observedAt)
			}
			// ts_control::client::map_stream replaces the compact status change
			// with a PeerChange for the same ID. Unknown then means no change.
			for patch in response.peersChangedPatch ?? [] {
				changes[patch.nodeId] = NodeStatus(
					online: patch.online,
					lastSeen: patch.lastSeen?.text,
					observedAt: observedAt
				)
			}
			for (id, status) in changes where status != .unknown {
				statuses[id] = status
			}
		}
		receive(
			update.snapshot,
			stack: stack,
			observedAt: observedAt,
			peerStatuses: statuses,
			selfStatus: response.node == nil && !update.replacesPrevious ? selfInfo?.status : nil
		)
	}
}
