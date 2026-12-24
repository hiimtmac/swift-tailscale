// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Testing

@testable import Netstack

@Suite("Dynamic TCP port allocation")
struct EphemeralPortTests {
	/// Without the in-use check, 300 random draws from 16,384 ports collide with
	/// about 94% probability; a shared 4-tuple left one connection never completing.
	@Test("Outgoing connections never share a local port on one address")
	func uniquePorts() throws {
		var config = NetstackConfiguration()
		config.tcpBufferSize = 8
		var stack = StackInterface(configuration: config)
		let listener = try stack.listenTCP(at: TCPEndpoint(address: tcpLocal.address, port: 50000))
		var ports: Set<UInt16> = [50000]
		for _ in 0..<300 {
			let port = try stack.ephemeralTCPPort(on: tcpLocal.address)
			#expect((49152...UInt16.max).contains(port))
			#expect(ports.insert(port).inserted)
			_ = try stack.connectTCP(from: TCPEndpoint(address: tcpLocal.address, port: port), to: tcpRemote)
		}
		try stack.closeTCPListener(listener)
	}

	@Test("A closed listener's port is available before its slot is reused")
	func closedListenerPort() throws {
		var config = NetstackConfiguration()
		config.tcpBufferSize = 8
		var stack = StackInterface(configuration: config)
		// Every dynamic port has a listener, so allocation can only find a released one.
		var listeners: [UInt16: TCPHandle] = [:]
		for port in 49152...UInt16.max {
			listeners[port] = try stack.listenTCP(at: TCPEndpoint(address: tcpLocal.address, port: port))
		}
		#expect(throws: NetstackError.unaddressable) { try stack.ephemeralTCPPort(on: tcpLocal.address) }
		try stack.closeTCPListener(try #require(listeners[51234]))
		_ = stack.pollTCP(now: .zero)
		#expect(try stack.ephemeralTCPPort(on: tcpLocal.address) == 51234)
	}
}
