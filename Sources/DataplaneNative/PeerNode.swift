// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import BART
package import Control
import Dataplane
import Keys

/// Runtime projection of the already merged Go wire model. The owned original
/// preserves metadata for lookups without introducing a second control decoder.
package struct PeerNode: Sendable {
	package let node: Control::Node
	package let hostname: String
	package let fqdn: String?
	package let acceptedRoutes: [IPPrefix]
	package let derpRegion: UInt32?

	package init(_ node: Control::Node) {
		self.node = node
		let name = node.name.last == "." ? String(node.name.dropLast()) : node.name
		if let dot = name.firstIndex(of: ".") {
			hostname = String(name[..<dot])
			fqdn = name
		} else {
			hostname = name
			fqdn = nil
		}
		acceptedRoutes = (node.allowedIps ?? node.addresses).map(\.prefix)
		// Go's magicsock sends nothing to an expired peer, relay included; the
		// legacy and Hostinfo regions must not stand in for its cleared home region.
		if node.expired {
			derpRegion = nil
		} else {
			derpRegion =
				Self.region(node.homeDerp)
				?? Self.legacyRegion(node.legacyDerpString)
				?? Self.region(node.hostInfo.netInfo?.preferredDerp ?? 0)
		}
	}

	var discoKey: DiscoPublicKey? {
		node.discoKey == DiscoPublicKey(bytes: .init(repeating: 0)) ? nil : node.discoKey
	}

	/// Work tied to an endpoint/key must be invalidated when its inputs change.
	func hasSameWorkInputs(as other: Self) -> Bool {
		node.key == other.node.key && discoKey == other.discoKey
			&& node.endpoints == other.node.endpoints && node.addresses == other.node.addresses
			&& acceptedRoutes == other.acceptedRoutes && derpRegion == other.derpRegion
	}
}

extension PeerNode {
	private static func region(_ value: Int) -> UInt32? {
		guard let result = UInt32(exactly: value), result > 0 else { return nil }
		return result
	}

	private static func legacyRegion(_ value: String) -> UInt32? {
		// Go's tailcfg.DerpMagicIP; the legacy string's port is the region ID.
		let prefix = "127.3.3.40:"
		guard value.hasPrefix(prefix), let result = UInt16(value.dropFirst(prefix.count)), result > 0
		else {
			return nil
		}
		return UInt32(result)
	}
}
