// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Compatibility
import Testing
import Tunnel
import Wire

@testable import Netstack

/// Node listeners defer ring storage until a SYN arrives and cap unaccepted
/// connections, each of which otherwise holds both rings.
@Suite("TCP listener memory bounds")
struct TCPListenerMemoryTests {
	@Test("A node listener allocates its rings only when a SYN arrives")
	func lazyRings() throws {
		var server = StackInterface(configuration: .nodeRuntime)
		try server.setAddresses([tcpLocal.address])
		let listener = try server.listenTCP(at: tcpLocal)
		let placeholder = server.tcpListeners[listener.index].current
		let idle = server.tcpSockets[placeholder.index].connection.received.buffer.capacity
		#expect(idle == 0)
		var client = StackInterface(configuration: .nodeRuntime)
		try client.setAddresses([tcpRemote.address])
		let connection = try client.connectTCP(from: tcpRemote, to: tcpLocal)
		tcpPump(&client, &server)
		let pending = try server.acceptTCP(listener)
		let accepted = try #require(pending)
		let capacity = server.tcpSockets[accepted.index].connection.received.buffer.capacity
		#expect(capacity == NetstackConfiguration.nodeRuntime.tcpBufferSize)
		#expect(try client.sendTCP(connection, bytes: [1, 2, 3].span) == 3)
		tcpPump(&client, &server)
		let received = try (server.receiveTCP(accepted, maximumLength: nil)).tcpReadBytes()
		#expect(received == [1, 2, 3])
	}

	@Test("Connections beyond the backlog are refused while earlier ones stay queued")
	func backlog() throws {
		var configuration = NetstackConfiguration.nodeRuntime
		configuration.tcpListenBacklog = 2
		var server = StackInterface(configuration: configuration)
		var client = StackInterface(configuration: .nodeRuntime)
		try server.setAddresses([tcpLocal.address])
		try client.setAddresses([tcpRemote.address])
		let listener = try server.listenTCP(at: tcpLocal)
		var connections: [TCPHandle] = []
		for port in UInt16(49600)..<49603 {
			try connections.append(client.connectTCP(from: .init(address: tcpRemote.address, port: port), to: tcpLocal))
			tcpPump(&client, &server)
		}
		#expect(server.tcpListeners[listener.index].pending.count == 2)
		#expect(try client.tcpState(connections[0]) == .established)
		#expect(try client.tcpState(connections[2]) != .established)
	}

	@Test("Abandoned node handshakes release the backlog and rings after six retries")
	func abandonedHandshake() throws {
		var configuration = NetstackConfiguration.nodeRuntime
		configuration.tcpListenBacklog = 1
		var server = StackInterface(configuration: configuration)
		try server.setAddresses([tcpLocal.address])
		let listener = try server.listenTCP(at: tcpLocal)
		var client = StackInterface(configuration: .nodeRuntime)
		try client.setAddresses([tcpRemote.address])
		let abandoned = try client.connectTCP(from: tcpRemote, to: tcpLocal)
		var opening = client.pollTCP(now: .zero)
		for index in opening.indices {
			_ = server.process(Packet.take(from: &opening[index]), now: .zero)
		}
		let pending = try #require(server.tcpListeners[listener.index].pending.first)
		let initialCount = server.pollTCP(now: .zero).count
		#expect(initialCount == 1)
		// Go's default permits six SYN retransmissions. Keep this stack's existing
		// 60-second RTO cap: 1 + 2 + 4 + 8 + 16 + 32 + 60 = 123 seconds.
		for seconds in [1, 3, 7, 15, 31, 63] {
			let count = server.pollTCP(now: .seconds(seconds)).count
			#expect(count == 1)
			#expect(server.tcpListeners[listener.index].pending.count == 1)
		}
		let expiredCount = server.pollTCP(now: .seconds(123)).count
		#expect(expiredCount == 0)
		#expect(server.tcpListeners[listener.index].pending.isEmpty)
		let released = server.tcpSockets[pending.index].released
		let receiveCapacity = server.tcpSockets[pending.index].connection.received.buffer.capacity
		let transmitCapacity = server.tcpSockets[pending.index].connection.transmitted.capacity
		#expect(released)
		#expect(receiveCapacity == 0)
		#expect(transmitCapacity == 0)
		#expect(server.nextTCPDeadline == nil)

		client.releaseTCP(abandoned)
		let next = try client.connectTCP(from: .init(address: tcpRemote.address, port: 49601), to: tcpLocal)
		tcpPump(&client, &server, now: .seconds(124))
		#expect(try client.tcpState(next) == .established)
		#expect(try server.acceptTCP(listener) != nil)
	}

	@Test("Reset handshakes free a bounded backlog without an accept call")
	func resetHandshake() throws {
		var configuration = NetstackConfiguration.nodeRuntime
		configuration.tcpListenBacklog = 1
		var server = StackInterface(configuration: configuration)
		try server.setAddresses([tcpLocal.address])
		let listener = try server.listenTCP(at: tcpLocal)
		var syn = TCPSegment(source: tcpRemote, destination: tcpLocal)
		syn.flags = 2
		syn.sequence = tcpRemoteSequence
		_ = server.process(syn.encode(Span()), now: .zero)
		let initialCount = server.pollTCP(now: .zero).count
		#expect(initialCount == 1)
		var reset = syn
		reset.flags = 4
		reset.sequence &+= 1
		_ = server.process(reset.encode(Span()), now: .zero)
		#expect(server.tcpListeners[listener.index].pending.isEmpty)
		_ = server.pollTCP(now: .zero)
		_ = server.process(syn.encode(Span()), now: .zero)
		let replacementCount = server.pollTCP(now: .zero).count
		#expect(replacementCount == 1)
		#expect(server.tcpListeners[listener.index].pending.count == 1)
	}

	@Test("Established connections waiting for accept do not expire")
	func establishedBacklog() throws {
		var server = StackInterface(configuration: .nodeRuntime)
		var client = StackInterface(configuration: .nodeRuntime)
		try server.setAddresses([tcpLocal.address])
		try client.setAddresses([tcpRemote.address])
		let listener = try server.listenTCP(at: tcpLocal)
		_ = try client.connectTCP(from: tcpRemote, to: tcpLocal)
		tcpPump(&client, &server)
		_ = server.pollTCP(now: .seconds(600))
		let pending = try server.acceptTCP(listener)
		let accepted = try #require(pending)
		#expect(try server.tcpState(accepted) == .established)
	}

	@Test("The default bounds SYN-ACK retries (N11); nil retains smoltcp's", arguments: [false, true])
	func defaultSynACKRetries(_ reference: Bool) throws {
		var server = StackInterface(configuration: reference ? .unboundedReference : .init())
		try server.setAddresses([tcpLocal.address])
		let listener = try server.listenTCP(at: tcpLocal)
		var syn = TCPSegment(source: tcpRemote, destination: tcpLocal)
		syn.flags = 2
		syn.sequence = tcpRemoteSequence
		_ = server.process(syn.encode(Span()), now: .zero)
		for seconds in [0, 1, 3, 7, 15, 31, 63] {
			let count = server.pollTCP(now: .seconds(seconds)).count
			#expect(count == 1)
		}
		for seconds in [123, 183] {
			let count = server.pollTCP(now: .seconds(seconds)).count
			#expect(count == (reference ? 1 : 0))
		}
		#expect(server.tcpListeners[listener.index].pending.count == (reference ? 1 : 0))
	}

	@Test("The default refuses connections beyond a 128-connection backlog (N11)")
	func defaultBacklog() throws {
		var configuration = NetstackConfiguration()
		configuration.tcpBufferSize = 64
		var server = StackInterface(configuration: configuration)
		var client = StackInterface(configuration: configuration)
		try server.setAddresses([tcpLocal.address])
		try client.setAddresses([tcpRemote.address])
		let listener = try server.listenTCP(at: tcpLocal)
		var connections: [TCPHandle] = []
		for port in UInt16(49_000)..<UInt16(49_129) {
			try connections.append(
				client.connectTCP(from: .init(address: tcpRemote.address, port: port), to: tcpLocal)
			)
			tcpPump(&client, &server)
		}
		#expect(server.tcpListeners[listener.index].pending.count == 128)
		#expect(try client.tcpState(connections[127]) == .established)
		#expect(try client.tcpState(connections[128]) != .established)
	}

	@Test(
		"Closing a listener resets and releases half-open handshakes",
		arguments: [
			NetstackConfiguration.nodeRuntime, NetstackConfiguration(), NetstackConfiguration.unboundedReference,
		]
	)
	func closeHalfOpenListener(_ configuration: NetstackConfiguration) throws {
		var server = StackInterface(configuration: configuration)
		try server.setAddresses([tcpLocal.address])
		let listener = try server.listenTCP(at: tcpLocal)
		var syn = TCPSegment(source: tcpRemote, destination: tcpLocal)
		syn.flags = 2
		syn.sequence = tcpRemoteSequence
		_ = server.process(syn.encode(Span()), now: .zero)
		_ = server.pollTCP(now: .zero)
		let pending = try #require(server.tcpListeners[listener.index].pending.first)
		try server.closeTCPListener(listener)
		let reset = server.pollTCP(now: .zero)
		try #require(reset.count == 1)
		#expect(try isTCPReset(reset[0]))
		let receiveCapacity = server.tcpSockets[pending.index].connection.received.buffer.capacity
		let transmitCapacity = server.tcpSockets[pending.index].connection.transmitted.capacity
		#expect(receiveCapacity == 0)
		#expect(transmitCapacity == 0)
		#expect(server.nextTCPDeadline == nil)
	}

	@Test("A handshake can finish after its final permitted retransmission")
	func finalRetry() throws {
		var server = StackInterface(configuration: .nodeRuntime)
		var client = StackInterface(configuration: .nodeRuntime)
		try server.setAddresses([tcpLocal.address])
		try client.setAddresses([tcpRemote.address])
		let listener = try server.listenTCP(at: tcpLocal)
		let connection = try client.connectTCP(from: tcpRemote, to: tcpLocal)
		var opening = client.pollTCP(now: .zero)
		for index in opening.indices { _ = server.process(Packet.take(from: &opening[index]), now: .zero) }
		for seconds in [0, 1, 3, 7, 15, 31] { _ = server.pollTCP(now: .seconds(seconds)) }
		var final = server.pollTCP(now: .seconds(63))
		#expect(final.count == 1)
		for index in final.indices { _ = client.process(Packet.take(from: &final[index]), now: .seconds(63)) }
		tcpPump(&client, &server, now: .seconds(63))
		_ = server.pollTCP(now: .seconds(123))
		#expect(try client.tcpState(connection) == .established)
		let pending = try server.acceptTCP(listener)
		let accepted = try #require(pending)
		#expect(try server.tcpState(accepted) == .established)
	}
}

private func isTCPReset(_ packet: borrowing Packet) throws -> Bool {
	let bytes = packet.bytes
	let header = try IPv4HeaderView(bytes)
	return try TCPHeaderView(bytes.extracting(header.headerLength...)).rst
}
