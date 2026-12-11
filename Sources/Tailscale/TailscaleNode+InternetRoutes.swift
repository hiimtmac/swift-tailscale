// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
import Control

extension TailscaleNode {
	/// Fails a dial to `address` at once when it would leave through the
	/// selected exit node and that node is definitely unusable. A destination
	/// that a tailnet or accepted subnet route covers is unaffected. Without a
	/// selection, internet destinations keep having no route (RT1); while a
	/// selection is pending its packets are dropped until the routes apply.
	func checkInternetRoute(to address: IPAddress) throws(NodeError) {
		let selection = publishedExitNodeStatus.selection
		if case .off = selection { return }
		guard usesDefaultRoute(address) else { return }
		switch selection {
		case .off, .pending: return
		case .unavailable(_, let reason): throw .exitNodeUnavailable(reason)
		case .active(let route):
			guard address.isIPv4 ? route.ipv4 : route.ipv6 else { throw .exitNodeUnavailable(.notOffered) }
		}
	}

	/// Whether only a default route would carry `address`: no peer's own
	/// addresses or accepted subnet routes cover it.
	func usesDefaultRoute(_ address: IPAddress) -> Bool {
		guard let snapshot else { return true }
		// This node's own addresses are delivered locally.
		if snapshot.node?.addresses.contains(where: { $0.prefix.contains(address.raw) }) == true { return false }
		let policy = configuration.preferences.routePolicy
		for peer in snapshot.peers.values {
			for prefix in peer.routes(under: policy) where prefix.length > 0 && prefix.contains(address.raw) {
				return false
			}
		}
		return true
	}
}
