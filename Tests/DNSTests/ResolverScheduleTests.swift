// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from tailscale.com v1.104.7 net/dns/resolver/forwarder_test.go
// (TestResolversWithDelays) and net/dns/publicdns/publicdns_test.go
// (TestDoHEndpointFromIP).
import Control
import DNS
import Testing

@Suite("Go forwarder resolver schedule and DoH upgrade")
struct ResolverScheduleTests {
	@Test(
		"TestResolversWithDelays",
		arguments: [
			(["1.2.3.4", "2.3.4.5"], ["1.2.3.4", "2.3.4.5"]),
			(["8.8.8.8", "8.8.4.4"], ["https://dns.google/dns-query", "8.8.8.8+500", "8.8.4.4+700"]),
			(
				["2001:4860:4860::8888", "2001:4860:4860::8844"],
				["https://dns.google/dns-query", "2001:4860:4860::8888+500", "2001:4860:4860::8844+700"]
			),
			(
				["8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844"],
				[
					"https://dns.google/dns-query", "8.8.8.8+500", "8.8.4.4+700", "2001:4860:4860::8888+500",
					"2001:4860:4860::8844+700",
				]
			),
			(["9.9.9.9", "2620:fe::fe"], ["https://dns.quad9.net/dns-query", "9.9.9.9+500", "2620:fe::fe+500"]),
			(["2a07:a8c0::c3:a884"], ["https://dns.nextdns.io/c3a884"]),
			(["https://dns.nextdns.io/c3a884"], ["https://dns.nextdns.io/c3a884"]),
			(["2606:1a40:0:6:7b5b:5949:35ad:0"], ["2606:1a40:0:6:7b5b:5949:35ad:0"]),
			(["2606:1a40::1"], ["https://freedns.controld.com/p1", "2606:1a40::1+500"]),
			(["https://dns.controld.com/hyq3ipr2ct"], ["https://dns.controld.com/hyq3ipr2ct"]),
		]
	)
	func schedule(input: [String], expected: [String]) throws {
		let resolvers = try input.map { try DNSResolver(addr: DNSResolverAddress($0)) }
		let schedule = ResolverSchedule.withDelays(resolvers).map { entry in
			let milliseconds =
				entry.delay.components.seconds * 1000 + entry.delay.components.attoseconds / 1_000_000_000_000_000
			return entry.resolver.addr.text + (milliseconds == 0 ? "" : "+\(milliseconds)")
		}
		#expect(schedule == expected)
	}

	@Test(
		"TestDoHEndpointFromIP",
		arguments: [
			("2606:1a40::", "https://freedns.controld.com/p0", false),
			("2606:1a40:1::1", "https://freedns.controld.com/p1", false),
			("76.76.2.1", "https://freedns.controld.com/p1", false),
			("76.76.10.4", "https://freedns.controld.com/family", false),
			("2606:1a40:0:0:0:1234:5678:9abc", "", false),
			("2606:1a40:1:0:0:1234:5678:9abc", "", false),
			("2606:1a40::22", "", false),
			("8.8.8.8", "https://dns.google/dns-query", false),
			("2a07:a8c0::c3:a884", "https://dns.nextdns.io/c3a884", true),
		]
	)
	func endpoint(text: String, base: String, dohOnly: Bool) throws {
		let found = try PublicDoHProviders.endpoint(of: address(text))
		#expect(found?.base ?? "" == base)
		#expect(found?.dohOnly ?? false == dohOnly)
	}
}
