// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from tailscale.com v1.106.3:
// - ipn/ipnlocal/dnsconfig_test.go TestDNSConfigForNetmap (the cases without
//   the Windows hosts file or extension routes, which this node has neither);
// - ipn/ipnlocal/local_test.go TestDNSConfigForNetmapForExitNodeConfigs,
//   TestWireguardExitNodeDNSResolvers and the exitNodeCanProxyDNS rules:
//   capability version 26 or the peerapi-dns-proxy service, at peerAPIBase +
//   /dns-query;
// - net/dns/resolver/forwarder_test.go TestHasConfiguredRouteFor (without its
//   ambient cloud-host route, which this node never configures).
// The route(for:) precedence follows net/dns/resolver/tsdns.go resolveLocal and
// forwarder.resolvers under tsnet's no-op OS configurator (net/dns/manager.go
// compileConfig).
import DNS
import Keys
import Testing

@testable import Control

@Suite("Go dnsConfigForNetmap")
struct DNSPlanTests {
	@Test("empty: without CorpDNS, no routes, resolvers or search domains")
	func empty() throws {
		var snapshot = try Self.snapshot()
		snapshot.dnsConfig!.resolvers = [Self.resolver("9.9.9.9")]
		snapshot.dnsConfig!.searchDomains = ["corp.example"]
		snapshot.dnsConfig!.extraRecords = try [.a(name: "foo.com", address: IPAddressText("1.2.3.4"))]
		let plan = DNSPlan(snapshot: snapshot, acceptDNS: false)
		// extra_records: control's records are still answered, but no route covers them.
		#expect(plan.routes.isEmpty && plan.defaultResolvers.isEmpty && plan.searchDomains.isEmpty)
		#expect(plan.route(for: "www.example.com") == .unrouted)
	}

	@Test("corp_dns_misc: MagicDNS roots and search domains")
	func corpDNSMisc() throws {
		var snapshot = NetmapSnapshot()
		var node = Control::Node()
		node.name = "host.some.domain.net."
		snapshot.node = node
		var dns = DNSConfig()
		dns.magicDNS = true
		dns.searchDomains = ["foo.com", "bar.com"]
		snapshot.dnsConfig = dns
		let plan = DNSPlan(snapshot: snapshot)
		let reverse = ["0.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa"] + (64...127).map { "\($0).100.in-addr.arpa" }
		#expect(plan.routes.keys.sorted() == (reverse + ["some.domain.net"]).sorted())
		#expect(plan.routes.values.allSatisfy { $0.isEmpty })
		#expect(plan.searchDomains == ["foo.com", "bar.com"])
		#expect(plan.defaultResolvers.isEmpty && plan.mode == .none)
	}

	@Test("android_does_NOT_need_fallbacks: control's resolvers make fallbacks unnecessary")
	func defaultsWithoutFallbacks() throws {
		var snapshot = NetmapSnapshot()
		var dns = DNSConfig()
		dns.resolvers = [Self.resolver("8.8.8.8")]
		dns.fallbackResolvers = [Self.resolver("8.8.4.4")]
		dns.routes = ["foo.com.": [Self.resolver("1.2.3.4")]]
		snapshot.dnsConfig = dns
		let plan = DNSPlan(snapshot: snapshot)
		#expect(plan.defaultResolvers.map(\.addr.text) == ["8.8.8.8"] && plan.mode == .controlResolvers)
		#expect(plan.routes.mapValues { $0.map(\.addr.text) } == ["foo.com": ["1.2.3.4"]])
	}

	@Test("exit_nodes_need_fallbacks: an exit node that resolves nothing uses control's fallbacks")
	func fallbacks() throws {
		var snapshot = NetmapSnapshot()
		var dns = DNSConfig()
		dns.fallbackResolvers = [Self.resolver("8.8.4.4")]
		snapshot.dnsConfig = dns
		// The selected exit node need not be in the network map.
		let plan = DNSPlan(snapshot: snapshot, exitNodeID: "some-id")
		#expect(plan.mode == .fallbackResolvers)
		#expect(plan.defaultResolvers.map(\.addr.text) == ["8.8.4.4"])
		#expect(plan.routes.isEmpty)
	}

	@Test("not_exit_node_NOT_need_fallbacks: without an exit node, no fallbacks")
	func noExitNodeNoFallbacks() throws {
		var snapshot = NetmapSnapshot()
		var dns = DNSConfig()
		dns.fallbackResolvers = [Self.resolver("8.8.4.4")]
		snapshot.dnsConfig = dns
		let plan = DNSPlan(snapshot: snapshot)
		#expect(plan.defaultResolvers.isEmpty && plan.routes.isEmpty && plan.mode == .none)
		#expect(plan.route(for: "example.com") == .unrouted)
		#expect(!plan.hasConfiguredRoute(for: "example.com"))
	}

	@Test("self_expired: an expired node configures nothing")
	func selfExpired() throws {
		var snapshot = try Self.snapshot()
		snapshot.node!.expired = true
		snapshot.dnsConfig!.magicDNS = true
		snapshot.dnsConfig!.resolvers = [Self.resolver("9.9.9.9")]
		let plan = DNSPlan(snapshot: snapshot, exitNodeID: "stable-2")
		#expect(plan.mode == .none && plan.routes.isEmpty && plan.defaultResolvers.isEmpty)
	}

	@Test("drop_invalid_search_domains_and_route_suffixes")
	func dropInvalidNames() throws {
		var snapshot = NetmapSnapshot()
		var dns = DNSConfig()
		let long = String(repeating: "a", count: 64) + ".com"
		dns.searchDomains = [long, "evil.com\nnameserver 6.6.6.6", "good.example.com"]
		dns.routes = [long: [Self.resolver("1.2.3.4")], "good.route.example.com": [Self.resolver("1.2.3.4")]]
		snapshot.dnsConfig = dns
		let plan = DNSPlan(snapshot: snapshot)
		#expect(plan.routes.mapValues { $0.map(\.addr.text) } == ["good.route.example.com": ["1.2.3.4"]])
		#expect(plan.searchDomains == ["good.example.com"])
	}

	@Test(
		"dnsname.ToFQDN validation",
		arguments: [
			("", ""), (".", ""), ("Example.COM.", "example.com"), (".example.com", "example.com"),
			("a..b", nil), ("a b", nil), ("a\u{7f}", nil),
			(String(repeating: "a", count: 63), String(repeating: "a", count: 63)),
			(String(repeating: "a", count: 64), nil),
			(
				Array(repeating: String(repeating: "a", count: 49), count: 5).joined(separator: "."),
				Array(repeating: String(repeating: "a", count: 49), count: 5).joined(separator: ".")
			),
			(Array(repeating: String(repeating: "a", count: 50), count: 5).joined(separator: "."), nil),
		] as [(String, String?)]
	)
	func fqdn(name: String, expected: String?) {
		#expect(DNSPlan.fqdn(name) == expected)
	}

	// MARK: TestDNSConfigForNetmapForExitNodeConfigs

	@Test("TestDNSConfigForNetmapForExitNodeConfigs", arguments: ExitNodeCase.all)
	func exitNodeConfigs(_ testCase: ExitNodeCase) throws {
		var snapshot = NetmapSnapshot()
		var wireGuard = Control::Node()
		wireGuard.id = 1
		wireGuard.stableId = "wg"
		wireGuard.isWireguardOnly = true
		wireGuard.exitNodeDNSResolvers = [Self.resolver("wg.example.com")]
		var tailscale = Control::Node()
		tailscale.id = 2
		tailscale.stableId = "ts"
		tailscale.cap = CapabilityVersion(rawValue: 26)
		snapshot.peers = [1: wireGuard, 2: tailscale]
		var dns = DNSConfig()
		let resolver = { (address: String) in
			var resolver = Self.resolver(address)
			resolver.useWithExitNode = address == ExitNodeCase.flagged
			return resolver
		}
		dns.resolvers = testCase.resolvers.map(resolver)
		dns.routes = testCase.routes.mapValues { $0.map(resolver) }
		snapshot.dnsConfig = dns
		let plan = DNSPlan(snapshot: snapshot, exitNodeID: testCase.exitNode.isEmpty ? nil : testCase.exitNode)
		// No self address: peerAPIBase is empty.
		#expect(plan.defaultResolvers.map(\.addr.text) == testCase.wantDefaults)
		#expect(plan.routes.mapValues { $0.map(\.addr.text) } == testCase.wantRoutes)
		#expect(plan.defaultResolvers.allSatisfy { $0.useWithExitNode == ($0.addr.text == ExitNodeCase.flagged) })
	}

	struct ExitNodeCase: Sendable, CustomTestStringConvertible {
		static let flagged = "usewithexitnode.example.com"
		let name: String
		let exitNode: String
		let resolvers: [String]
		let routes: [String: [String]]
		let wantDefaults: [String]
		let wantRoutes: [String: [String]]
		var testDescription: String { name }

		static let all: [Self] = {
			let defaults = ["default.example.com"]
			let containsFlagged = [flagged] + defaults
			let base = ["route.example.com.": ["route.example.com"]]
			let containsEmpty = base.merging(["empty.example.com.": []]) { $1 }
			let containsFlaggedRoutes = base.merging(["withexit.example.com.": [flagged]]) { $1 }
			let containsBoth = containsFlaggedRoutes.merging(["empty.example.com.": []]) { $1 }
			let flaggedRoutes = ["withexit.example.com": [flagged]]
			let emptyRoutes = ["empty.example.com": [String]()]
			let bothRoutes = flaggedRoutes.merging(emptyRoutes) { $1 }
			let doh = ["/dns-query"]
			let canonical = { (routes: [String: [String]]) in
				Dictionary(uniqueKeysWithValues: routes.map { (DNSPlan.fqdn($0.key)!, $0.value) })
			}
			return [
				Self(
					name: "noExit/noRoutes/noResolver",
					exitNode: "",
					resolvers: [],
					routes: [:],
					wantDefaults: [],
					wantRoutes: [:]
				),
				Self(
					name: "tsExit/noRoutes/noResolver",
					exitNode: "ts",
					resolvers: [],
					routes: [:],
					wantDefaults: doh,
					wantRoutes: [:]
				),
				Self(
					name: "tsExit/noRoutes/defaultResolver",
					exitNode: "ts",
					resolvers: defaults,
					routes: [:],
					wantDefaults: doh,
					wantRoutes: [:]
				),
				Self(
					name: "tsExit/noRoutes/flaggedResolverOnly",
					exitNode: "ts",
					resolvers: containsFlagged,
					routes: [:],
					wantDefaults: [flagged],
					wantRoutes: [:]
				),
				Self(
					name: "tsExit/routes/noResolver",
					exitNode: "ts",
					resolvers: [],
					routes: base,
					wantDefaults: doh,
					wantRoutes: [:]
				),
				Self(
					name: "tsExit/routes/defaultResolver",
					exitNode: "ts",
					resolvers: defaults,
					routes: base,
					wantDefaults: doh,
					wantRoutes: [:]
				),
				Self(
					name: "tsExit/routes/flaggedResolverOnly",
					exitNode: "ts",
					resolvers: containsFlagged,
					routes: base,
					wantDefaults: [flagged],
					wantRoutes: [:]
				),
				Self(
					name: "tsExit/flaggedRoutesOnly/defaultResolver",
					exitNode: "ts",
					resolvers: defaults,
					routes: containsFlaggedRoutes,
					wantDefaults: doh,
					wantRoutes: flaggedRoutes
				),
				Self(
					name: "tsExit/flaggedRoutesOnly/flaggedResolverOnly",
					exitNode: "ts",
					resolvers: containsFlagged,
					routes: containsFlaggedRoutes,
					wantDefaults: [flagged],
					wantRoutes: flaggedRoutes
				),
				Self(
					name: "tsExit/emptyRoutesOnly/defaultResolver",
					exitNode: "ts",
					resolvers: defaults,
					routes: containsEmpty,
					wantDefaults: doh,
					wantRoutes: emptyRoutes
				),
				Self(
					name: "tsExit/flaggedAndEmptyRoutesOnly/defaultResolver",
					exitNode: "ts",
					resolvers: defaults,
					routes: containsBoth,
					wantDefaults: doh,
					wantRoutes: bothRoutes
				),
				Self(
					name: "tsExit/flaggedAndEmptyRoutesOnly/flaggedResolverOnly",
					exitNode: "ts",
					resolvers: containsFlagged,
					routes: containsBoth,
					wantDefaults: [flagged],
					wantRoutes: bothRoutes
				),
				Self(
					name: "wgExit/noRoutes/noResolver",
					exitNode: "wg",
					resolvers: [],
					routes: [:],
					wantDefaults: ["wg.example.com"],
					wantRoutes: [:]
				),
				Self(
					name: "wgExit/noRoutes/defaultResolver",
					exitNode: "wg",
					resolvers: defaults,
					routes: [:],
					wantDefaults: defaults,
					wantRoutes: [:]
				),
				Self(
					name: "wgExit/routes/defaultResolver",
					exitNode: "wg",
					resolvers: defaults,
					routes: base,
					wantDefaults: defaults,
					wantRoutes: canonical(base)
				),
				Self(
					name: "wgExit/routes/noResolver",
					exitNode: "wg",
					resolvers: [],
					routes: base,
					wantDefaults: ["wg.example.com"],
					wantRoutes: canonical(base)
				),
			]
		}()
	}

	@Test("TestWireguardExitNodeDNSResolvers: only a WireGuard-only exit node's resolvers")
	func wireGuardExitNodeResolvers() throws {
		var snapshot = NetmapSnapshot()
		snapshot.dnsConfig = DNSConfig()
		// no peers, then a non-WireGuard peer, no matching IDs and a WireGuard peer
		#expect(DNSPlan(snapshot: snapshot, exitNodeID: "1").mode == .none)
		var peer = Control::Node()
		peer.id = 1
		peer.stableId = "1"
		peer.exitNodeDNSResolvers = [Self.resolver("dns.example.com")]
		snapshot.peers = [1: peer]
		#expect(DNSPlan(snapshot: snapshot, exitNodeID: "1").mode == .none)
		snapshot.peers[1]!.isWireguardOnly = true
		#expect(DNSPlan(snapshot: snapshot, exitNodeID: "2").mode == .none)
		let plan = DNSPlan(snapshot: snapshot, exitNodeID: "1")
		#expect(plan.mode == .wireGuardExitNode && plan.defaultResolvers.map(\.addr.text) == ["dns.example.com"])
	}

	// MARK: Exit-node resolver selection (earlier ports, kept)

	@Test("An older exit node without fallbacks has no resolver, never the host's (EX3)")
	func noResolvers() throws {
		let plan = try Self.plan(Self.snapshot())
		#expect(plan.mode == .none)
		#expect(plan.defaultResolvers.isEmpty)
		#expect(plan.route(for: "example.com") == .unrouted)
	}

	@Test("An older exit node uses control's resolvers and every split route")
	func olderExitNodeResolvers() throws {
		var snapshot = try Self.snapshot()
		snapshot.dnsConfig!.resolvers = [Self.resolver("9.9.9.9")]
		snapshot.dnsConfig!.fallbackResolvers = [Self.resolver("8.8.4.4")]
		snapshot.dnsConfig!.routes = ["corp.example.": [Self.resolver("10.0.0.53")]]
		let plan = try Self.plan(snapshot)
		#expect(plan.mode == .controlResolvers)
		#expect(plan.defaultResolvers.map(\.addr.text) == ["9.9.9.9"])
		#expect(plan.route(for: "Host.Corp.Example.") == .forward([Self.resolver("10.0.0.53")]))
	}

	@Test("A DoH-capable exit node resolves public names on its peer API", arguments: [26, 0])
	func peerAPIDNS(capability: Int) throws {
		var snapshot = try Self.snapshot()
		snapshot.peers[2]!.cap = CapabilityVersion(rawValue: Int64(capability))
		var services = [Self.service(.peerAPI4, 1234), Self.service(.peerAPI6, 5678)]
		if capability < 26 { services.append(Self.service(.peerAPIDNSProxy, 1)) }
		snapshot.peers[2]!.hostInfo.services = services
		// Without UseWithExitNode, control's resolvers and routes give way to the exit node.
		snapshot.dnsConfig!.resolvers = [Self.resolver("9.9.9.9")]
		snapshot.dnsConfig!.routes = ["corp.example": [Self.resolver("10.0.0.53")]]
		let plan = try Self.plan(snapshot)
		#expect(plan.mode == .exitNode)
		#expect(plan.defaultResolvers.map(\.addr.text) == ["http://100.64.0.2:1234/dns-query"])
		#expect(plan.route(for: "host.corp.example") == .forward(plan.defaultResolvers))
		// An IPv6-only node uses the exit node's peerapi6 port and address.
		snapshot.node!.addresses = try [IPPrefixText("fd7a::1/128")]
		let v6 = try Self.plan(snapshot)
		#expect(v6.defaultResolvers.map(\.addr.text) == ["http://[fd7a::2]:5678/dns-query"])
	}

	@Test("conn25-split-dns-with-exit-node: UseWithExitNode resolvers and routes still apply")
	func useWithExitNode() throws {
		var snapshot = try Self.snapshot()
		snapshot.peers[2]!.cap = CapabilityVersion(rawValue: 26)
		snapshot.peers[2]!.hostInfo.services = [Self.service(.peerAPI4, 1234)]
		var marked = Self.resolver("1.1.1.1")
		marked.useWithExitNode = true
		snapshot.dnsConfig!.resolvers = [Self.resolver("9.9.9.9"), marked]
		var markedRoute = Self.resolver("10.0.0.54")
		markedRoute.useWithExitNode = true
		snapshot.dnsConfig!.routes = [
			"kept.example.": [Self.resolver("10.0.0.53"), markedRoute],
			"dropped.example.": [Self.resolver("10.0.0.55")],
			"local.example.": [],
		]
		let plan = try Self.plan(snapshot)
		#expect(plan.mode == .controlResolvers)
		#expect(plan.defaultResolvers.map(\.addr.text) == ["1.1.1.1"])
		#expect(plan.route(for: "a.kept.example") == .forward([markedRoute]))
		#expect(plan.route(for: "a.dropped.example") == .forward([marked]))
		// An empty route is authoritative: answered locally (Issue 2706).
		#expect(plan.route(for: "a.local.example") == .local)
	}

	@Test("MagicDNS roots and control's extra records never leave the node")
	func localNames() throws {
		var snapshot = try Self.snapshot()
		snapshot.dnsConfig!.magicDNS = true
		snapshot.dnsConfig!.resolvers = [Self.resolver("9.9.9.9")]
		snapshot.dnsConfig!.extraRecords = try [.a(name: "svc.other.example.", address: IPAddressText("100.100.1.1"))]
		let plan = try Self.plan(snapshot)
		for name in ["unknown.example.ts.net", "2.0.64.100.in-addr.arpa", "svc.other.example", "bad name"] {
			#expect(plan.route(for: name) == .local, "\(name)")
		}
		#expect(plan.route(for: "www.other.example") == .forward([Self.resolver("9.9.9.9")]))
	}

	// MARK: Resolver precedence

	@Test("TestHasConfiguredRouteFor: split routes match their names, a default route every name")
	func hasConfiguredRoute() throws {
		var snapshot = try Self.snapshot()
		snapshot.dnsConfig!.routes = ["corp.example.com.": [Self.resolver("192.0.2.53")]]
		var plan = DNSPlan(snapshot: snapshot)
		#expect(plan.hasConfiguredRoute(for: "db.corp.example.com."))
		#expect(!plan.hasConfiguredRoute(for: "db.other.example.com."))
		// A global (".") route makes every name routed.
		snapshot.dnsConfig!.routes["."] = [Self.resolver("192.0.2.1")]
		plan = DNSPlan(snapshot: snapshot)
		#expect(plan.hasConfiguredRoute(for: "db.other.example.com."))
		#expect(plan.route(for: "db.other.example.com") == .forward([Self.resolver("192.0.2.1")]))
		// So do default resolvers, which become the root route.
		snapshot.dnsConfig!.routes = [:]
		snapshot.dnsConfig!.resolvers = [Self.resolver("192.0.2.2")]
		plan = DNSPlan(snapshot: snapshot)
		#expect(plan.hasConfiguredRoute(for: "db.any.example.com."))
		// Empty routes forward nothing, so they configure no route.
		snapshot.dnsConfig!.resolvers = []
		snapshot.dnsConfig!.magicDNS = true
		plan = DNSPlan(snapshot: snapshot)
		#expect(!plan.hasConfiguredRoute(for: "peer1.example.ts.net"))
	}

	@Test("Any empty route covering a name answers it locally, before a more specific forward route")
	func localPrecedence() throws {
		var snapshot = try Self.snapshot()
		snapshot.dnsConfig!.resolvers = [Self.resolver("9.9.9.9")]
		snapshot.dnsConfig!.routes = [
			"local.example": [],
			"fwd.local.example": [Self.resolver("10.0.0.53")],
			"corp.example": [Self.resolver("10.0.0.54")],
			"db.corp.example": [Self.resolver("10.0.0.55")],
		]
		let plan = DNSPlan(snapshot: snapshot)
		#expect(plan.route(for: "a.fwd.local.example") == .local)
		// Go still reports a configured route: its forwarder holds one.
		#expect(plan.hasConfiguredRoute(for: "a.fwd.local.example"))
		#expect(plan.route(for: "x.db.corp.example") == .forward([Self.resolver("10.0.0.55")]))
		#expect(plan.route(for: "x.corp.example") == .forward([Self.resolver("10.0.0.54")]))
		#expect(plan.route(for: "example") == .forward([Self.resolver("9.9.9.9")]))
		// An empty root route makes every name local, defaults or not.
		snapshot.dnsConfig!.routes["."] = []
		#expect(DNSPlan(snapshot: snapshot).route(for: "x.corp.example") == .local)
	}

	private static func plan(_ snapshot: NetmapSnapshot) throws -> DNSPlan {
		DNSPlan(snapshot: snapshot, exitNodeID: "stable-2")
	}

	private static func resolver(_ address: String) -> DNSResolver {
		// Every test address parses: DNSResolverAddress keeps unknown forms as `.other`.
		DNSResolver(addr: (try? DNSResolverAddress(address)) ?? .other(address))
	}

	private static func service(_ proto: ServiceProtocol, _ port: UInt16) -> Service {
		var service = Service()
		service.proto = proto
		service.port = port
		return service
	}

	private static func snapshot() throws -> NetmapSnapshot {
		// This node (1) and an exit node (2), each with both families.
		var snapshot = NetmapSnapshot()
		for index in 1...2 {
			var node = Control::Node()
			node.id = Int64(index)
			node.stableId = "stable-\(index)"
			node.name = "peer\(index).example.ts.net."
			node.key = NodePublicKey(bytes: .init(repeating: UInt8(index)))
			node.addresses = try [IPPrefixText("100.64.0.\(index)/32"), IPPrefixText("fd7a::\(index)/128")]
			node.allowedIps = try node.addresses + [IPPrefixText("0.0.0.0/0"), IPPrefixText("::/0")]
			if index == 1 { snapshot.node = node } else { snapshot.peers[node.id] = node }
		}
		snapshot.dnsConfig = DNSConfig()
		return snapshot
	}
}
