// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control

/// Browser WSS authenticates the URL's host. It cannot apply native socket-IP
/// overrides or a different TLS certificate name, so those endpoints are excluded.
enum BrowserRelayPolicy {
	static func urls(_ region: DerpRegion) -> [String] {
		region.nodes.compactMap { server in
			guard !server.stunOnly, !server.insecureForTests,
				BrowserPeerDirectory.validHostname(server.hostname),
				server.certName.isEmpty || server.certName == server.hostname
			else { return nil }
			let port = server.derpPort == 0 || server.derpPort == 443 ? "" : ":\(server.derpPort)"
			return "wss://\(server.hostname)\(port)/derp"
		}
	}

	static func homeCandidates(
		_ map: DerpMap,
		preferred: Int?
	) -> [Int] {
		map.regions.keys.filter { id in
			guard id > 0, let region = map.regions[id] else { return false }
			return !region.noMeasureNoHome && !urls(region).isEmpty
		}.sorted { lhs, rhs in
			if (lhs == preferred) != (rhs == preferred) { return lhs == preferred }
			if map.regions[lhs]!.avoid != map.regions[rhs]!.avoid { return !map.regions[lhs]!.avoid }
			return lhs < rhs
		}
	}

	static func peerRegion(_ node: Node) -> Int? {
		if node.homeDerp > 0 { return node.homeDerp }
		// Go tailcfg.DerpMagicIP; the legacy port field carries the region ID.
		let prefix = "127.3.3.40:"
		if node.legacyDerpString.hasPrefix(prefix), let value = UInt16(node.legacyDerpString.dropFirst(prefix.count)),
			value > 0
		{
			return Int(value)
		}
		if let value = node.hostInfo.netInfo?.preferredDerp, value > 0 { return value }
		return nil
	}
}
