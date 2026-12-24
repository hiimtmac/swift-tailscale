// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Testing

@testable import Control
@testable import Tailscale

@Suite("Go ipn/ipnlocal MagicDNS node resolution")
struct MagicDNSReferenceTests {
	@Test(
		"TestResolveMagicDNS node cases",
		arguments: [
			("fqdn", "peer1.tail-scale.ts.net", IPAddressFamily.any, "100.64.0.2"),
			("short_name", "peer1", .any, "100.64.0.2"),
			("self_fqdn", "self.tail-scale.ts.net", .any, "100.64.0.1"),
			("self_short", "self", .any, "100.64.0.1"),
			("tcp4", "peer1", .ipv4, "100.64.0.2"),
			("tcp6", "peer1", .ipv6, "fd7a:115c:a1e0::2"),
			("v6only_tcp", "v6only", .any, "fd7a:115c:a1e0::3"),
			("v6only_tcp4_miss", "v6only", .ipv4, ""),
			("unknown", "nope", .any, ""),
		]
	)
	func reference(test: (String, String, IPAddressFamily, String)) throws {
		let resolver = try MagicDNS(snapshot: .magicDNSFixture())
		#expect(resolver.resolve(test.1, family: test.2)?.description == (test.3.isEmpty ? nil : test.3))
	}

	@Test("tsdial canonMapKey: case folding and exactly one trailing dot")
	func canonicalNames() throws {
		let resolver = try MagicDNS(snapshot: .magicDNSFixture())
		for name in ["PEER1", "pEeR1.", "PEER1.TAIL-SCALE.TS.NET."] {
			#expect(resolver.resolve(name, family: .any)?.description == "100.64.0.2")
		}
		for name in ["", ".", "..", "peer1..", ".peer1", "peer1.wrong.ts.net", "peer1\n", "peer1\0"] {
			#expect(resolver.resolve(name, family: .any) == nil)
		}
	}

	@Test("Only the local tailnet suffix yields search names, including multi-label names")
	func searchNames() throws {
		var snapshot = try NetmapSnapshot.magicDNSFixture()
		snapshot.peers[2]!.name = "service.peer1.tail-scale.ts.net."
		snapshot.peers[3]!.name = "shared.other.ts.net."
		let resolver = MagicDNS(snapshot: snapshot)
		#expect(resolver.resolve("service.peer1", family: .any)?.description == "100.64.0.2")
		#expect(resolver.resolve("peer1", family: .any) == nil)
		#expect(resolver.resolve("shared", family: .any) == nil)
		#expect(resolver.resolve("shared.other.ts.net", family: .any)?.description == "fd7a:115c:a1e0::3")
		snapshot.peers[3]!.name = "not-tail-scale.ts.net."
		#expect(MagicDNS(snapshot: snapshot).resolve("not-", family: .any) == nil)
	}

	@Test("The local suffix is compared without case, so short names work however control spells it")
	func mixedCaseSuffix() throws {
		var snapshot = try NetmapSnapshot.magicDNSFixture()
		snapshot.node!.name = "me.Tail-Scale.TS.NET."
		for name in ["web.tail-scale.ts.net.", "Web.Tail-Scale.TS.NET."] {
			snapshot.peers[2]!.name = name
			let resolver = MagicDNS(snapshot: snapshot)
			for query in ["web", "WEB", "me", "web.tail-scale.ts.net", "WEB.TAIL-SCALE.TS.NET."] {
				#expect(resolver.resolve(query, family: .any) != nil, "\(query)")
			}
		}
	}

	@Test("ExtraRecords resolve after node names, which win, as Go's resolveMagicDNS")
	func extraRecords() throws {
		var snapshot = try NetmapSnapshot.magicDNSFixture()
		var dns = DNSConfig()
		dns.extraRecords = try [
			.a(name: "svc.tail-scale.ts.net.", address: IPAddressText("100.100.1.1")),
			.aaaa(name: "SVC.tail-scale.ts.net.", address: IPAddressText("fd7a::99")),
			.a(name: "peer1.tail-scale.ts.net.", address: IPAddressText("100.100.1.2")),
			.other(name: "txt.tail-scale.ts.net.", type: "TXT", value: "x"),
		]
		snapshot.dnsConfig = dns
		let resolver = MagicDNS(snapshot: snapshot)
		#expect(resolver.resolve("svc.tail-scale.ts.net", family: .any)?.description == "100.100.1.1")
		#expect(resolver.resolve("svc.tail-scale.ts.net.", family: .ipv6)?.description == "fd7a::99")
		#expect(resolver.resolve("peer1.tail-scale.ts.net", family: .any)?.description == "100.64.0.2")
		#expect(resolver.resolve("txt.tail-scale.ts.net", family: .any) == nil)
	}

	@Test("nodeAddrForNetwork: prefer IPv4 regardless of address order, retaining first of each family")
	func addressOrder() throws {
		var snapshot = try NetmapSnapshot.magicDNSFixture()
		snapshot.peers[2]!.addresses = try [
			IPPrefixText("fd7a::2/128"), IPPrefixText("100.64.0.2/32"),
			IPPrefixText("100.64.0.3/32"), IPPrefixText("fd7a::3/128"),
		]
		let resolver = MagicDNS(snapshot: snapshot)
		#expect(resolver.resolve("peer1", family: .any)?.description == "100.64.0.2")
		#expect(resolver.resolve("peer1", family: .ipv6)?.description == "fd7a::2")
		snapshot.peers[2]!.addresses = []
		#expect(MagicDNS(snapshot: snapshot).resolve("peer1", family: .any) == nil)
	}

	@Test("TestNodeBackendMagicDNSHosts: forward lookup updates, rename and removal")
	func updates() throws {
		var snapshot = try NetmapSnapshot.magicDNSFixture()
		let retained = MagicDNS(snapshot: snapshot)
		snapshot.peers[2]!.name = "renamed.tail-scale.ts.net."
		snapshot.peers[2]!.addresses = try [IPPrefixText("100.64.0.42/32")]
		let renamed = MagicDNS(snapshot: snapshot)
		#expect(renamed.resolve("peer1", family: .any) == nil)
		#expect(renamed.resolve("renamed", family: .any)?.description == "100.64.0.42")
		#expect(retained.resolve("peer1", family: .any)?.description == "100.64.0.2")
		snapshot.peers.removeValue(forKey: 2)
		#expect(MagicDNS(snapshot: snapshot).resolve("renamed", family: .any) == nil)
		snapshot.peers[2] = try NetmapSnapshot.magicDNSFixture().peers[2]
		#expect(MagicDNS(snapshot: snapshot).resolve("peer1", family: .any)?.description == "100.64.0.2")
		snapshot.node!.name = "self.other.ts.net."
		let moved = MagicDNS(snapshot: snapshot)
		#expect(moved.resolve("peer1", family: .any) == nil)
		#expect(moved.resolve("peer1.tail-scale.ts.net", family: .any)?.description == "100.64.0.2")
	}

	@Test("TestNodeBackendIndexReuseEviction: removing a prior owner preserves the new claim")
	func nameReuse() throws {
		var snapshot = try NetmapSnapshot.magicDNSFixture()
		snapshot.peers[3]!.name = snapshot.peers[2]!.name
		#expect(MagicDNS(snapshot: snapshot).resolve("peer1", family: .any)?.description == "fd7a:115c:a1e0::3")
		snapshot.peers.removeValue(forKey: 2)
		#expect(MagicDNS(snapshot: snapshot).resolve("peer1", family: .any)?.description == "fd7a:115c:a1e0::3")
		snapshot.peers.removeValue(forKey: 3)
		#expect(MagicDNS(snapshot: snapshot).resolve("peer1", family: .any) == nil)
	}
}
