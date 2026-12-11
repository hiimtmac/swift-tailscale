// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
@testable import ControlNative
import Disco
import Testing
import Transport

@testable import Dataplane
@testable import DataplaneNative

@Suite("Scoped IPv6 discovery socket boundaries")
struct ScopedEndpointTests {
	@Test("Discovery keeps separate interfaces through probing and route selection")
	func scopedDiscovery() async throws {
		let fixture = try await DiscoveryFixture.make()
		var node = try await fixture.remote.node()
		let first = try SocketAddressText("[fe80::1%1]:1234")
		let second = try SocketAddressText("[fe80::1%2]:1234")
		node.endpoints = try [
			first, second, SocketAddressText("[fe80::1%swift-tailscale-no-such-interface]:1234"),
		]
		try await fixture.runtime.apply(NetmapSnapshot.runtimeSnapshot([node]))
		let step = await fixture.step()
		#expect(step.failures.isEmpty)
		#expect(step.packets.count == 3)
		#expect(await fixture.runtime.pendingDiscoProbeCount == 2)
		let firstEndpoint = try Disco.Endpoint(control: first)
		let secondEndpoint = try Disco.Endpoint(control: second)
		#expect(step.packets.contains { $0.destination.endpoint == .udp(firstEndpoint) })
		let chosen = try #require(
			step.packets.first { $0.destination.endpoint == .udp(secondEndpoint) }
		)
		await fixture.clock.advance(by: .milliseconds(1))
		try await fixture.reply(chosen)
		#expect(await fixture.runtime.pendingDiscoProbeCount == 1)
		await fixture.clock.advance(by: .milliseconds(4999))
		_ = await fixture.step()
		#expect(await fixture.runtime.underlayRoute(fixture.peer)?.endpoint == .udp(secondEndpoint))
	}

	@Test("Local scopes survive Control, discovery and native socket round trips")
	func roundTrip() throws {
		for scope in [UInt32(0), 1, UInt32.max] {
			for text in ["fe80::1", "2001:db8::1", "::ffff:192.0.2.1"] {
				let control = try SocketAddressText("[\(text)%\(scope)]:1234")
				let endpoint = try Disco.Endpoint(control: control)
				#expect(endpoint.scopeID == scope)
				#expect(try Disco.Endpoint(socket: endpoint.socketAddress()) == endpoint)
			}
		}
		let a = try Disco.Endpoint(control: SocketAddressText("[fe80::1%1]:1234"))
		let b = try Disco.Endpoint(control: SocketAddressText("[fe80::1%2]:1234"))
		#expect(a != b)
		#expect(a < b)
		#expect(Set([a, b]).count == 2)
	}

	@Test("Disco wire encoding omits the local-only interface scope")
	func wireScope() throws {
		let endpoint = try Disco.Endpoint(control: SocketAddressText("[fe80::1%1]:1234"))
		let bytes = try withTemporaryAllocation(of: UInt8.self, capacity: 18) {
			output throws(WireError) in
			try endpoint.write(to: &output)
			return ScopedEndpointTests.scopedEndpointBytes(output.span)
		}
		let decoded = try Disco.Endpoint(bytes.span)
		#expect(decoded.scopeID == 0)
		#expect(decoded.address == endpoint.address)
		#expect(decoded.port == endpoint.port)
		#expect(decoded != endpoint)
	}
}

extension ScopedEndpointTests {
	fileprivate static func scopedEndpointBytes(_ bytes: Span<UInt8>) -> [UInt8] {
		bytes.indices.map { bytes[$0] }
	}
}
