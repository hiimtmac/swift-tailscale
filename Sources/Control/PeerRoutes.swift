// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Rust routes every AllowedIPs prefix. See RT1. Offline exit nodes route nothing. See EX1.
package import BART

/// Which advertised prefixes a node routes to, and accepts from, a peer.
///
/// A peer's own Tailscale addresses are always routed. Subnet routes follow
/// `acceptsSubnetRoutes`, Go's `RouteAll`. Exit routes (`0.0.0.0/0`, `::/0`)
/// go only to the selected exit node (`exitNodeID`): an unselected advertising
/// peer cannot become this node's egress or claim arbitrary internet source
/// addresses.
package struct PeerRoutePolicy: Sendable, Equatable {
	package var acceptsSubnetRoutes: Bool
	/// Whether every peer's default route (`0.0.0.0/0`, `::/0`) is routed to it.
	/// A Tailcat client routes everything to its one server, as Go Tailcat does;
	/// tailnet nodes route default routes only to ``exitNodeID`` (RT1).
	package var acceptsDefaultRoute: Bool
	/// The stable ID of the selected exit node, Go's `Prefs.ExitNodeID`. Only
	/// that peer's default routes are routed, and only while control does not
	/// report it offline (EX1). nil selects none.
	package var exitNodeID: String?

	package init(acceptsSubnetRoutes: Bool, acceptsDefaultRoute: Bool = false, exitNodeID: String? = nil) {
		self.acceptsSubnetRoutes = acceptsSubnetRoutes
		self.acceptsDefaultRoute = acceptsDefaultRoute
		self.exitNodeID = exitNodeID
	}

	/// Go's platform default for `RouteAll`: on where the official client is
	/// a mobile or desktop app (iOS, tvOS, Android, Windows), off elsewhere,
	/// including macOS outside Tailscale's own app and Linux.
	package static var platformAcceptsSubnetRoutes: Bool {
		#if os(iOS) || os(tvOS) || os(watchOS) || os(visionOS) || os(Android) || os(Windows)
			true
		#else
			false
		#endif
	}
}

extension Node {
	/// The prefixes routed to this peer under `policy`, in control order.
	/// AllowedIPs is the source, defaulting to the addresses when absent; an
	/// expired peer contributes nothing, as in Go. Go's upgradeNode reduces an
	/// UnsignedPeerAPIOnly peer's AllowedIPs to its own addresses, so it can
	/// neither carry subnet routes nor source other nodes' addresses.
	package func routes(under policy: PeerRoutePolicy) -> [IPPrefix] {
		guard !expired else { return [] }
		let exitNode = policy.acceptsDefaultRoute || isUsableExitNode(for: policy)
		return advertisedPrefixes.filter { route in
			if route.isExitRoute, !addresses.contains(route) { return exitNode }
			return isOwnAddress(route) || policy.acceptsSubnetRoutes
		}.map(\.prefix)
	}

	/// Whether one of ``routes(under:)``, other than a default route, covers
	/// `address`, without building them.
	package func carries(_ address: IPAddress, under policy: PeerRoutePolicy) -> Bool {
		guard !expired else { return false }
		return advertisedPrefixes.contains { route in
			route.length > 0 && route.prefix.contains(address) && (policy.acceptsSubnetRoutes || isOwnAddress(route))
		}
	}

	private func isOwnAddress(_ route: IPPrefixText) -> Bool {
		route.length == route.ip.bitCount && route.prefix.address.isTailscaleAddress || addresses.contains(route)
	}

	/// Whether this peer offers to be an exit node: its AllowedIPs carry both
	/// default routes, as Go's `ipnstate.PeerStatus.ExitNodeOption` reports
	/// (`tsaddr.ContainsExitRoutes`). Presence and expiry do not change it.
	package var offersExitNode: Bool {
		let families = exitRouteFamilies
		return families.ipv4 && families.ipv6
	}

	/// Which default routes this peer advertises, by family.
	package var exitRouteFamilies: (ipv4: Bool, ipv6: Bool) {
		let defaults = advertisedPrefixes.filter(\.isExitRoute)
		return (defaults.contains { $0.ip.isIPv4 }, defaults.contains { !$0.ip.isIPv4 })
	}

	/// The selected exit node carries default routes unless control reports it
	/// offline. Go keeps routing to an offline exit node; failing closed
	/// instead is EX1. Unknown presence counts as online.
	private func isUsableExitNode(for policy: PeerRoutePolicy) -> Bool {
		policy.exitNodeID.map { !$0.isEmpty && $0 == stableId } == true && online != false
	}

	private var advertisedPrefixes: [IPPrefixText] {
		unsignedPeerApiOnly ? addresses : allowedIps ?? addresses
	}
}

extension IPPrefixText {
	/// Go's tsaddr.IsExitRoute: exactly `0.0.0.0/0` or `::/0`. A `/0` with
	/// host bits, such as `1.2.3.4/0`, is an ordinary subnet route.
	var isExitRoute: Bool { length == 0 && ip.number == 0 }
}

extension IPAddress {
	/// Go's tsaddr.IsTailscaleIP: CGNAT 100.64.0.0/10 except the ChromeOS VM
	/// range 100.115.92.0/23, or the Tailscale ULA fd7a:115c:a1e0::/48. An
	/// IPv4-mapped address (`::ffff:a.b.c.d`) is judged as its IPv4 address.
	package var isTailscaleAddress: Bool {
		switch self {
		case .v4(let bytes):
			// /10 fixes the top 2 bits of the second octet; /23 the top 7 bits of the third.
			let cgnat = bytes[0] == 100 && bytes[1] & 0xC0 == 64
			let chromeOS = bytes[0] == 100 && bytes[1] == 115 && bytes[2] & 0xFE == 92
			return cgnat && !chromeOS
		case .v6(let bytes):
			// ::ffff:0:0/96: ten zero bytes, then 0xFFFF.
			if (0..<10).allSatisfy({ bytes[$0] == 0 }), bytes[10] == 0xFF, bytes[11] == 0xFF {
				return IPAddress.v4([bytes[12], bytes[13], bytes[14], bytes[15]]).isTailscaleAddress
			}
			return bytes[0] == 0xFD && bytes[1] == 0x7A && bytes[2] == 0x11 && bytes[3] == 0x5C
				&& bytes[4] == 0xA1 && bytes[5] == 0xE0
		}
	}
}
