// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from tailscale.com v1.104.7 ipn/ipnlocal/dnsconfig_test.go
// TestDNSConfigForNetmap: exit_nodes_need_fallbacks,
// conn25-split-dns-with-exit-node (without the conn25 app routes) and the
// self_expired case, plus local_test.go's exitNodeCanProxyDNS rules: capability
// version 26 or the peerapi-dns-proxy service, at peerAPIBase + /dns-query.
import DNS
import Keys
import Testing

@testable import Control

@Suite("Go dnsConfigForNetmap resolver selection with an exit node")
struct ExitNodeDNSPlanTests {
	@Test("exit_nodes_need_fallbacks: an older exit node uses control's fallback resolvers")
	func fallbacks() throws {
		var snapshot = try Self.snapshot()
		snapshot.dnsConfig!.fallbackResolvers = try [DNSResolver(addr: DNSResolverAddress("8.8.4.4"))]
		let plan = try Self.plan(snapshot)
		#expect(plan.mode == .fallbackResolvers)
		#expect(plan.defaultResolvers.map(\.addr.text) == ["8.8.4.4"])
	}

	@Test("An older exit node without fallbacks has no resolver, never the host's (EX3)")
	func noResolvers() throws {
		let plan = try Self.plan(Self.snapshot())
		#expect(plan.mode == .none)
		#expect(plan.defaultResolvers.isEmpty)
		#expect(plan.resolvers(for: "example.com").resolvers.isEmpty)
	}

	@Test("An older exit node uses control's resolvers and every split route")
	func olderExitNodeResolvers() throws {
		var snapshot = try Self.snapshot()
		snapshot.dnsConfig!.resolvers = try [DNSResolver(addr: DNSResolverAddress("9.9.9.9"))]
		snapshot.dnsConfig!.fallbackResolvers = try [DNSResolver(addr: DNSResolverAddress("8.8.4.4"))]
		snapshot.dnsConfig!.routes = try ["corp.example.": [DNSResolver(addr: DNSResolverAddress("10.0.0.53"))]]
		let plan = try Self.plan(snapshot)
		#expect(plan.mode == .controlResolvers)
		#expect(plan.defaultResolvers.map(\.addr.text) == ["9.9.9.9"])
		#expect(plan.resolvers(for: "Host.Corp.Example.").resolvers.map(\.addr.text) == ["10.0.0.53"])
	}

	@Test("A DoH-capable exit node resolves public names on its peer API", arguments: [26, 0])
	func peerAPIDNS(capability: Int) throws {
		var snapshot = try Self.snapshot()
		snapshot.peers[2]!.cap = CapabilityVersion(rawValue: Int64(capability))
		var services = [Self.service(.peerAPI4, 1234), Self.service(.peerAPI6, 5678)]
		if capability < 26 { services.append(Self.service(.peerAPIDNSProxy, 1)) }
		snapshot.peers[2]!.hostInfo.services = services
		// Without UseWithExitNode, control's resolvers and routes give way to the exit node.
		snapshot.dnsConfig!.resolvers = try [DNSResolver(addr: DNSResolverAddress("9.9.9.9"))]
		snapshot.dnsConfig!.routes = try ["corp.example": [DNSResolver(addr: DNSResolverAddress("10.0.0.53"))]]
		let plan = try Self.plan(snapshot)
		#expect(plan.mode == .exitNode)
		#expect(plan.defaultResolvers.map(\.addr.text) == ["http://100.64.0.2:1234/dns-query"])
		#expect(plan.resolvers(for: "host.corp.example").routed == false)
		// An IPv6-only node uses the exit node's peerapi6 port and address.
		snapshot.node!.addresses = try [IPPrefixText("fd7a::1/128")]
		let v6 = ExitNodeDNSPlan(snapshot: snapshot, exitNode: snapshot.peers[2]!)
		#expect(v6.defaultResolvers.map(\.addr.text) == ["http://[fd7a::2]:5678/dns-query"])
	}

	@Test("conn25-split-dns-with-exit-node: UseWithExitNode resolvers and routes still apply")
	func useWithExitNode() throws {
		var snapshot = try Self.snapshot()
		snapshot.peers[2]!.cap = CapabilityVersion(rawValue: 26)
		snapshot.peers[2]!.hostInfo.services = [Self.service(.peerAPI4, 1234)]
		var marked = try DNSResolver(addr: DNSResolverAddress("1.1.1.1"))
		marked.useWithExitNode = true
		snapshot.dnsConfig!.resolvers = try [DNSResolver(addr: DNSResolverAddress("9.9.9.9")), marked]
		var markedRoute = try DNSResolver(addr: DNSResolverAddress("10.0.0.54"))
		markedRoute.useWithExitNode = true
		snapshot.dnsConfig!.routes = try [
			"kept.example.": [DNSResolver(addr: DNSResolverAddress("10.0.0.53")), markedRoute],
			"dropped.example.": [DNSResolver(addr: DNSResolverAddress("10.0.0.55"))],
			"local.example.": [],
		]
		let plan = try Self.plan(snapshot)
		#expect(plan.mode == .controlResolvers)
		#expect(plan.defaultResolvers.map(\.addr.text) == ["1.1.1.1"])
		#expect(plan.resolvers(for: "a.kept.example").resolvers.map(\.addr.text) == ["10.0.0.54"])
		#expect(plan.resolvers(for: "a.dropped.example").routed == false)
		// An empty route is authoritative: answered locally (Issue 2706).
		#expect(
			plan.resolvers(for: "a.local.example").resolvers.isEmpty && plan.resolvers(for: "a.local.example").routed
		)
	}

	@Test("MagicDNS roots and control's extra records never leave the node")
	func localNames() throws {
		var snapshot = try Self.snapshot()
		snapshot.dnsConfig!.magicDNS = true
		snapshot.dnsConfig!.resolvers = try [DNSResolver(addr: DNSResolverAddress("9.9.9.9"))]
		snapshot.dnsConfig!.extraRecords = try [.a(name: "svc.other.example.", address: IPAddressText("100.100.1.1"))]
		let plan = try Self.plan(snapshot)
		for name in ["unknown.example.ts.net", "2.0.64.100.in-addr.arpa", "svc.other.example"] {
			#expect(plan.resolvers(for: name).resolvers.isEmpty && plan.resolvers(for: name).routed, "\(name)")
		}
		#expect(plan.resolvers(for: "www.other.example").resolvers.map(\.addr.text) == ["9.9.9.9"])
	}

	@Test("self_expired: an expired node configures no resolver")
	func selfExpired() throws {
		var snapshot = try Self.snapshot()
		snapshot.node!.expired = true
		snapshot.dnsConfig!.resolvers = try [DNSResolver(addr: DNSResolverAddress("9.9.9.9"))]
		#expect(try Self.plan(snapshot).mode == .none)
	}

	private static func plan(_ snapshot: NetmapSnapshot) throws -> ExitNodeDNSPlan {
		ExitNodeDNSPlan(snapshot: snapshot, exitNode: snapshot.peers[2]!)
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
