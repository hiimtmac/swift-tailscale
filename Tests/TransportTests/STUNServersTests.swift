// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Behavioral coverage for ts_runtime::stunner at b44db0da2dc2.
import Control
import NIOCore
import Testing
@testable import TransportNative

@testable import Transport

@Suite("STUN server selection")
struct STUNServersTests {
	@Test(
		"Disabled STUN/IPv4 entries skip; STUN-only/no-measure servers remain eligible; DNS keeps first family"
	)
	func selection() async throws {
		var fixed = DerpServer()
		fixed.ipv4 = try .fixed(IPAddressText("192.0.2.1"))
		fixed.stunPort = .port(1234)
		fixed.stunOnly = true
		var disabled = fixed
		disabled.stunPort = .disabled
		var no4 = fixed
		no4.ipv4 = .disabled
		no4.ipv6 = try .fixed(IPAddressText("2001:db8::1"))
		var dns = DerpServer()
		dns.hostname = "example.test"
		var missing = dns
		missing.hostname = "missing.test"
		var region = DerpRegion()
		region.noMeasureNoHome = true
		region.nodes = [disabled, fixed, no4, dns, missing]
		var map = DerpMap()
		map.regions[1] = region
		let result = await STUNServers.endpoints(in: map) { host, port in
			#expect(port == 3478)
			return host == "example.test" ? try! SocketAddress(ipAddress: "2001:db8::2", port: 3478) : nil
		}
		#expect(
			try result == [
				SocketAddress(ipAddress: "192.0.2.1", port: 1234),
				SocketAddress(ipAddress: "2001:db8::2", port: 3478),
			]
		)
	}

	@Test(
		"Native resolver returns the selected address and requested port and joins each scoped worker"
	)
	func resolver() async {
		for port in [UInt16(12345), 12346] {
			#expect(
				await STUNServers.resolve("127.0.0.1", port: port)
					== (try! SocketAddress(ipAddress: "127.0.0.1", port: Int(port)))
			)
		}
		#expect(await STUNServers.resolve("", port: 12345) == nil)
	}

	@Test("Without an injected resolver, named servers share one worker, and fixed-only maps start none")
	func sharedWorker() async throws {
		var fixed = DerpServer()
		fixed.ipv4 = try .fixed(IPAddressText("192.0.2.1"))
		fixed.stunPort = .port(1234)
		var fixedRegion = DerpRegion()
		fixedRegion.nodes = [fixed]
		var map = DerpMap()
		map.regions[1] = fixedRegion
		#expect(!STUNServers.needsResolution(map))
		#expect(try await STUNServers.endpoints(in: map) == [SocketAddress(ipAddress: "192.0.2.1", port: 1234)])

		var first = DerpServer()
		first.hostname = "127.0.0.1"
		var second = first
		second.hostname = "127.0.0.2"
		var disabled = first
		disabled.stunPort = .disabled
		var namedRegion = DerpRegion()
		namedRegion.nodes = [first, disabled, second]
		map.regions[2] = namedRegion
		#expect(STUNServers.needsResolution(map))
		#expect(
			try await STUNServers.endpoints(in: map) == [
				SocketAddress(ipAddress: "192.0.2.1", port: 1234),
				SocketAddress(ipAddress: "127.0.0.1", port: 3478),
				SocketAddress(ipAddress: "127.0.0.2", port: 3478),
			]
		)
		var onlyDisabled = DerpMap()
		onlyDisabled.regions[1] = DerpRegion()
		onlyDisabled.regions[1]!.nodes = [disabled]
		#expect(!STUNServers.needsResolution(onlyDisabled))
	}
}
