// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Tailscale Service addresses, after tailscale.com v1.106.3
// wgengine/netstack/netstack.go (`shouldProcessInbound`, `isVIPServiceIP`):
// only the Service ports a listener serves are processed.
import BART
import Compatibility
import Testing
import Tunnel
import Wire

@testable import Netstack

private let serviceAddress: IPAddress = .v4([100, 120, 0, 7])
private let serviceEndpoint = TCPEndpoint(address: serviceAddress, port: 7000)

@Suite("Tailscale Service addresses at the interface")
struct ServiceAddressTests {
	private func server() throws -> StackInterface {
		var server = StackInterface(configuration: .nodeRuntime)
		try server.setAddresses([tcpLocal.address])
		server.setServiceAddresses([serviceAddress: "svc:echo"])
		return server
	}

	@Test("A Service listener accepts its port on the Service address")
	func accepts() throws {
		var client = StackInterface(configuration: .init())
		try client.setAddresses([tcpRemote.address])
		var server = try server()
		let listener = try server.listenTCPCatchAll(.service("svc:echo", port: 7000))
		let connection = try client.connectTCP(from: tcpRemote, to: serviceEndpoint)
		tcpPump(&client, &server)
		#expect(try client.tcpState(connection) == .established)
		let handle = try #require(try server.acceptTCP(listener))
		let (local, remote) = try server.endpointsTCP(handle)
		#expect(local == serviceEndpoint && remote == tcpRemote)
		#expect(try client.sendTCP(connection, bytes: [1, 2, 3].span) == 3)
		tcpPump(&client, &server)
		#expect(try server.receiveTCP(handle, maximumLength: nil).tcpReadBytes() == [1, 2, 3])
		#expect(try server.sendTCP(handle, bytes: [4].span) == 1)
		tcpPump(&client, &server)
		#expect(try client.receiveTCP(connection, maximumLength: nil).tcpReadBytes() == [4])
	}

	@Test("Segments no Service listener covers are dropped without a reset")
	func uncovered() throws {
		var server = try server()
		// No listener at all, then another port and another Service's listener.
		#expect(server.process(serviceSegment(to: serviceEndpoint, flags: 0x02), now: .zero).count == 0)
		_ = try server.listenTCPCatchAll(.service("svc:echo", port: 7001))
		_ = try server.listenTCPCatchAll(.service("svc:other", port: 7000))
		#expect(server.process(serviceSegment(to: serviceEndpoint, flags: 0x02), now: .zero).count == 0)
		#expect(server.process(serviceSegment(to: serviceEndpoint, flags: 0x10), now: .zero).count == 0)
		// An interface address still resets a closed port.
		let replies = server.process(
			serviceSegment(to: TCPEndpoint(address: tcpLocal.address, port: 9), flags: 0x02),
			now: .zero
		)
		#expect(replies.count == 1)
	}

	@Test("A covered port resets a segment without a connection, as an ordinary listener does")
	func coveredReset() throws {
		var server = try server()
		_ = try server.listenTCPCatchAll(.service("svc:echo", port: 7000))
		let replies = server.process(serviceSegment(to: serviceEndpoint, flags: 0x10), now: .zero)
		try #require(replies.count == 1)
		#expect(try isReset(replies[0]))
	}

	@Test("Ordinary listeners never take Service connections")
	func ordinaryListeners() throws {
		var server = try server()
		let unspecified = try server.listenTCP(at: TCPEndpoint(address: .v4([0, 0, 0, 0]), port: 7000))
		let exact = try server.listenTCP(at: serviceEndpoint)
		let catchAll = try server.listenTCPCatchAll(.unlistened(serviceAddress))
		#expect(server.process(serviceSegment(to: serviceEndpoint, flags: 0x02), now: .zero).count == 0)
		#expect(try server.acceptTCP(unspecified) == nil)
		#expect(try server.acceptTCP(exact) == nil)
		#expect(try server.acceptTCP(catchAll) == nil)
	}

	@Test("A connection is reset when its Service address leaves")
	func addressRemoved() throws {
		var client = StackInterface(configuration: .init())
		try client.setAddresses([tcpRemote.address])
		var server = try server()
		let listener = try server.listenTCPCatchAll(.service("svc:echo", port: 7000))
		_ = try client.connectTCP(from: tcpRemote, to: serviceEndpoint)
		tcpPump(&client, &server)
		let handle = try #require(try server.acceptTCP(listener))
		#expect(try server.tcpState(handle) == .established)
		server.setServiceAddresses([:])
		_ = server.pollTCP(now: .zero)
		#expect(try server.tcpState(handle) != .established)
		// Control's non-unicast and interface addresses are never Service addresses.
		server.setServiceAddresses([.v4([224, 0, 0, 1]): "svc:echo", tcpLocal.address: "svc:echo"])
		#expect(server.serviceAddresses.isEmpty)
	}
}

private func serviceSegment(
	to destination: TCPEndpoint,
	flags: UInt8
) -> Packet {
	var segment = TCPSegment(source: tcpRemote, destination: destination)
	segment.flags = flags
	segment.sequence = tcpRemoteSequence
	if flags & 0x10 != 0 { segment.acknowledgment = 1 }
	segment.window = 65535
	return segment.encode([UInt8]().span)
}

private func isReset(_ packet: borrowing Packet) throws -> Bool {
	let bytes = packet.bytes
	let header = try IPv4HeaderView(bytes)
	return try TCPHeaderView(bytes.extracting(header.headerLength...)).rst
}
