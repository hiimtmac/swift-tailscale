// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from tailscale.com v1.104.5 net/routemanager/routemanager_test.go, with
// the exit-node cases from v1.104.7 (TestExitNodeGating, TestExitNodeBlackhole)
// and tsaddr.ContainsExitRoutes (ipnstate.PeerStatus.ExitNodeOption).
import BART
import Testing

@testable import Control

@Suite("net/routemanager peer route eligibility")
struct PeerRoutesTests {
	private static let off = PeerRoutePolicy(acceptsSubnetRoutes: false)
	private static let on = PeerRoutePolicy(acceptsSubnetRoutes: true)

	@Test("TestUpsertPeerNodeView: own addresses are live; subnet and exit routes are gated")
	func classification() throws {
		let node = try Self.node(
			addresses: ["100.64.0.1/32", "fd7a:115c:a1e0::1/128"],
			allowed: ["100.64.0.1/32", "fd7a:115c:a1e0::1/128", "10.0.0.0/24", "0.0.0.0/0", "::/0"]
		)
		#expect(try node.routes(under: Self.off) == Self.prefixes(["100.64.0.1/32", "fd7a:115c:a1e0::1/128"]))
		// RouteAll admits the subnet route; without a selected exit node the /0s stay out.
		#expect(
			try node.routes(under: Self.on)
				== Self.prefixes(["100.64.0.1/32", "fd7a:115c:a1e0::1/128", "10.0.0.0/24"])
		)
	}

	@Test("carries(_:under:) agrees with the routes a peer is given, apart from default routes")
	func carries() throws {
		var exit = try Self.node(
			addresses: ["100.64.0.1/32", "fd7a:115c:a1e0::1/128", "192.0.2.7/32"],
			allowed: ["100.64.0.1/32", "100.64.9.9/32", "192.0.2.7/32", "10.0.0.0/8", "1.2.3.4/0", "0.0.0.0/0", "::/0"]
		)
		exit.stableId = "exit"
		var (expired, unsigned) = (exit, exit)
		expired.expired = true
		unsigned.unsignedPeerApiOnly = true
		let addresses = try [
			"100.64.0.1", "100.64.9.9", "100.64.0.2", "192.0.2.7", "10.1.2.3", "8.8.8.8", "fd7a:115c:a1e0::1",
			"2001:db8::1",
		].map { try IPAddressText($0).address }
		for policy in [Self.off, Self.on, PeerRoutePolicy(acceptsSubnetRoutes: false, exitNodeID: "exit")] {
			for peer in [exit, expired, unsigned] {
				let routes = peer.routes(under: policy).filter { $0.length > 0 }
				for address in addresses {
					#expect(peer.carries(address, under: policy) == routes.contains { $0.contains(address) })
				}
			}
		}
		#expect(exit.carries(addresses[0], under: Self.off) && !exit.carries(addresses[4], under: Self.off))
		#expect(exit.carries(addresses[4], under: Self.on) && !exit.carries(addresses[5], under: Self.on))
	}

	@Test("TestExitNodeGating: an unselected exit node routes no /0")
	func exitNode() throws {
		let node = try Self.node(addresses: ["100.64.0.1/32"], allowed: ["100.64.0.1/32", "0.0.0.0/0", "::/0"])
		for policy in [Self.off, Self.on] {
			#expect(try node.routes(under: policy) == Self.prefixes(["100.64.0.1/32"]))
		}
	}

	@Test("TestExitNodeGating: only the selected exit node routes its /0s, per family")
	func selectedExitNode() throws {
		var exit = try Self.node(addresses: ["100.64.0.1/32"], allowed: ["100.64.0.1/32", "0.0.0.0/0", "::/0"])
		exit.stableId = "exit"
		let selected = PeerRoutePolicy(acceptsSubnetRoutes: false, exitNodeID: "exit")
		#expect(try exit.routes(under: selected) == Self.prefixes(["100.64.0.1/32", "0.0.0.0/0", "::/0"]))
		// Another peer's selection leaves this one's /0s out, as deselection does.
		let other = PeerRoutePolicy(acceptsSubnetRoutes: true, exitNodeID: "other")
		#expect(try exit.routes(under: other) == Self.prefixes(["100.64.0.1/32"]))
		// Selecting a peer that offers no /0 adds nothing; one offering only IPv4 routes only it.
		var plain = try Self.node(addresses: ["100.64.0.2/32"], allowed: ["100.64.0.2/32", "10.0.0.0/24"])
		plain.stableId = "exit"
		#expect(try plain.routes(under: selected) == Self.prefixes(["100.64.0.2/32"]))
		var v4 = try Self.node(addresses: ["100.64.0.3/32"], allowed: ["100.64.0.3/32", "0.0.0.0/0"])
		v4.stableId = "exit"
		#expect(try v4.routes(under: selected) == Self.prefixes(["100.64.0.3/32", "0.0.0.0/0"]))
		// Selecting an exit node does not accept its subnet routes (Go's RouteAll is separate).
		var both = try Self.node(addresses: ["100.64.0.4/32"], allowed: ["100.64.0.4/32", "10.1.0.0/16", "0.0.0.0/0"])
		both.stableId = "exit"
		#expect(try both.routes(under: selected) == Self.prefixes(["100.64.0.4/32", "0.0.0.0/0"]))
	}

	@Test("EX1: a selected exit node that control reports offline or expired routes no /0")
	func unavailableExitNode() throws {
		var exit = try Self.node(addresses: ["100.64.0.1/32"], allowed: ["100.64.0.1/32", "0.0.0.0/0", "::/0"])
		exit.stableId = "exit"
		let selected = PeerRoutePolicy(acceptsSubnetRoutes: false, exitNodeID: "exit")
		exit.online = false
		#expect(try exit.routes(under: selected) == Self.prefixes(["100.64.0.1/32"]))
		// Unknown presence is not offline: Headscale and Go may omit it.
		exit.online = nil
		#expect(try exit.routes(under: selected) == Self.prefixes(["100.64.0.1/32", "0.0.0.0/0", "::/0"]))
		exit.expired = true
		#expect(exit.routes(under: selected).isEmpty)
	}

	@Test("Tailcat's default-route allowance is independent of exit-node selection")
	func tailcatDefaultRoute() throws {
		let node = try Self.node(addresses: ["100.64.0.1/32"], allowed: ["100.64.0.1/32", "0.0.0.0/0", "::/0"])
		let tailcat = PeerRoutePolicy(acceptsSubnetRoutes: true, acceptsDefaultRoute: true)
		#expect(try node.routes(under: tailcat) == Self.prefixes(["100.64.0.1/32", "0.0.0.0/0", "::/0"]))
	}

	@Test("ContainsExitRoutes: an exit-node candidate offers both default routes")
	func exitNodeOption() throws {
		let both = try Self.node(addresses: ["100.64.0.1/32"], allowed: ["100.64.0.1/32", "::/0", "0.0.0.0/0"])
		#expect(both.offersExitNode)
		#expect(try !Self.node(addresses: ["100.64.0.1/32"], allowed: ["100.64.0.1/32", "0.0.0.0/0"]).offersExitNode)
		#expect(try !Self.node(addresses: ["100.64.0.1/32"], allowed: ["100.64.0.1/32", "::/0"]).offersExitNode)
		#expect(try !Self.node(addresses: ["100.64.0.1/32"], allowed: ["100.64.0.1/32", "10.0.0.0/8"]).offersExitNode)
		// Go's upgradeNode reduces an UnsignedPeerAPIOnly peer's AllowedIPs to its addresses.
		var unsigned = try Self.node(addresses: ["100.64.0.1/32"], allowed: ["100.64.0.1/32", "0.0.0.0/0", "::/0"])
		unsigned.unsignedPeerApiOnly = true
		#expect(!unsigned.offersExitNode)
		// Presence and expiry do not change the offer, as in Go's status.
		var offline = try Self.node(addresses: ["100.64.0.1/32"], allowed: ["0.0.0.0/0", "::/0"])
		offline.online = false
		offline.expired = true
		#expect(offline.offersExitNode)
	}

	@Test("IsExitRoute: only exactly 0.0.0.0/0 and ::/0 are exit routes")
	func exactExitRoutes() throws {
		var node = try Self.node(addresses: ["100.64.0.1/32"], allowed: ["100.64.0.1/32", "1.2.3.4/0", "1::/0"])
		node.stableId = "exit"
		#expect(!node.offersExitNode)
		#expect(!node.exitRouteFamilies.ipv4 && !node.exitRouteFamilies.ipv6)
		// Go gates a /0 with host bits as a subnet route: RouteAll, not the exit node.
		let selected = PeerRoutePolicy(acceptsSubnetRoutes: false, exitNodeID: "exit")
		#expect(try node.routes(under: selected) == Self.prefixes(["100.64.0.1/32"]))
		let routeAll = PeerRoutePolicy(acceptsSubnetRoutes: true)
		#expect(try node.routes(under: routeAll) == Self.prefixes(["100.64.0.1/32", "1.2.3.4/0", "1::/0"]))
	}

	@Test("TestUpsertPeerNodeViewVIPService: single Tailscale IPs are not subnets")
	func vipService() throws {
		let node = try Self.node(
			addresses: ["100.64.0.1/32"],
			allowed: ["100.64.0.1/32", "100.100.5.5/32", "192.168.1.99/32", "10.0.0.0/24"]
		)
		#expect(try node.routes(under: Self.off) == Self.prefixes(["100.64.0.1/32", "100.100.5.5/32"]))
		#expect(
			try node.routes(under: Self.on)
				== Self.prefixes(["100.64.0.1/32", "100.100.5.5/32", "192.168.1.99/32", "10.0.0.0/24"])
		)
	}

	@Test("TestUpsertPeerNodeViewIneligible: an expired peer contributes nothing")
	func expired() throws {
		var node = try Self.node(addresses: ["100.64.0.1/32"], allowed: ["100.64.0.1/32"])
		node.expired = true
		#expect(node.routes(under: Self.on).isEmpty)
	}

	/// Go v1.104 control/controlclient/map.go upgradeNode: an unsigned peer's
	/// AllowedIPs are reduced to its addresses, so it cannot claim another node's.
	@Test("UnsignedPeerAPIOnly peers route only their own addresses")
	func unsignedPeerAPIOnly() throws {
		var node = try Self.node(
			addresses: ["100.64.0.1/32"],
			allowed: ["100.64.0.1/32", "100.64.0.9/32", "10.0.0.0/8"]
		)
		node.unsignedPeerApiOnly = true
		for policy in [Self.off, Self.on] {
			#expect(try node.routes(under: policy) == Self.prefixes(["100.64.0.1/32"]))
		}
	}

	@Test("TestIsTailscaleIP: Tailscale ranges exclude ChromeOS VMs and judge mapped IPv4 as IPv4")
	func tailscaleAddresses() throws {
		let inside = [
			"100.64.0.1", "100.127.255.255", "100.115.94.1", "fd7a:115c:a1e0::1", "100.67.19.57",
			"fd7a:115c:a1e0:3f2b:7a1d:4e88:9c2b:7f01", "::ffff:100.67.19.57",
		]
		let outside = [
			"100.63.255.255", "100.128.0.0", "100.115.92.1", "100.115.93.255", "fd7a:115c:a1e1::1", "10.10.10.10",
			"bc9d:0aa0:1f0a:69ab:eb5c:28e0:5456:a518", "100.115.92.157", "::ffff:10.10.10.10", "::ffff:100.115.92.157",
		]
		for text in inside { #expect(try IPAddressText(text).address.isTailscaleAddress, "\(text)") }
		for text in outside { #expect(try !IPAddressText(text).address.isTailscaleAddress, "\(text)") }
	}

	@Test("Absent AllowedIPs keep the Rust fallback to the node's addresses")
	func absentAllowedIPs() throws {
		var node = try Self.node(addresses: ["100.64.0.1/32"], allowed: [])
		node.allowedIps = nil
		#expect(try node.routes(under: Self.off) == Self.prefixes(["100.64.0.1/32"]))
	}

	private static func node(addresses: [String], allowed: [String]) throws -> Control::Node {
		var node = Control::Node()
		node.addresses = try addresses.map(IPPrefixText.init)
		node.allowedIps = try allowed.map(IPPrefixText.init)
		return node
	}

	private static func prefixes(_ texts: [String]) throws -> [IPPrefix] {
		try texts.map { try IPPrefixText($0).prefix }
	}
}
