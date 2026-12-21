// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
import Compatibility
import Testing

@testable import Netstack

@Suite("TCP listener pre-accept EOF regression")
struct TCPPreacceptEOFTests {
	@Test("Buffered requests survive peer half-close before accept", arguments: [false, true], [false, true])
	func bufferedRequests(
		ipv6: Bool,
		bounded: Bool
	) throws {
		let address: IPAddress =
			ipv6 ? .v6([0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]) : tcpLocal.address
		let remoteAddress: IPAddress =
			ipv6 ? .v6([0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]) : tcpRemote.address
		let local = TCPEndpoint(address: address, port: 8000)
		var configuration = bounded ? NetstackConfiguration.nodeRuntime : NetstackConfiguration.unboundedReference
		if bounded { configuration.tcpListenBacklog = 8 }
		var client = StackInterface(configuration: configuration)
		var server = StackInterface(configuration: configuration)
		try client.setAddresses([remoteAddress])
		try server.setAddresses([address])
		let listener = try server.listenTCP(at: local)
		var connections: [TCPHandle] = []
		for index in 0..<8 {
			let connection = try client.connectTCP(
				from: .init(address: remoteAddress, port: UInt16(49500 + index)),
				to: local
			)
			connections.append(connection)
			tcpPump(&client, &server)
			#expect(try client.sendTCP(connection, bytes: [UInt8(index), 42, 255].span) == 3)
			try client.closeTCP(connection)
			tcpPump(&client, &server)
		}

		// All eight handshakes and FINs complete before the first accept call.
		// No sleeps or scheduling race are needed to expose the lost requests.
		for index in 0..<8 {
			let pending = try server.acceptTCP(listener)
			let accepted = try #require(pending)
			#expect(try server.tcpState(accepted) == .closeWait)
			#expect(try server.endpointsTCP(accepted).1.port == UInt16(49500 + index))
			let prefix = try (server.receiveTCP(accepted, maximumLength: 1)).tcpReadBytes()
			let suffix = try (server.receiveTCP(accepted, maximumLength: nil)).tcpReadBytes()
			#expect(prefix == [UInt8(index)])
			#expect(suffix == [42, 255])
			switch try server.receiveTCP(accepted, maximumLength: nil) {
			case .finished: break
			default: Issue.record("Expected EOF after buffered request")
			}
			#expect(try server.sendTCP(accepted, bytes: [UInt8(index), 99].span) == 2)
			try server.closeTCP(accepted)
			tcpPump(&server, &client)
			let reply = try (client.receiveTCP(connections[index], maximumLength: nil)).tcpReadBytes()
			#expect(reply == [UInt8(index), 99])
			server.releaseTCP(accepted)
			client.releaseTCP(connections[index])
		}
		#expect(try server.acceptTCP(listener) == nil)
		try server.closeTCPListener(listener)
	}

	@Test("Half-closed requests occupy the bounded backlog until accepted")
	func boundedBacklog() throws {
		var configuration = NetstackConfiguration.nodeRuntime
		configuration.tcpListenBacklog = 1
		var client = StackInterface(configuration: configuration)
		var server = StackInterface(configuration: configuration)
		try client.setAddresses([tcpRemote.address])
		try server.setAddresses([tcpLocal.address])
		let listener = try server.listenTCP(at: tcpLocal)
		let first = try client.connectTCP(from: tcpRemote, to: tcpLocal)
		tcpPump(&client, &server)
		try client.closeTCP(first)
		tcpPump(&client, &server)
		#expect(server.tcpListeners[listener.index].pending.count == 1)
		let refused = try client.connectTCP(from: .init(address: tcpRemote.address, port: 49501), to: tcpLocal)
		tcpPump(&client, &server)
		#expect(try client.tcpState(refused) != .established)
		#expect(server.tcpListeners[listener.index].pending.count == 1)
		let pending = try server.acceptTCP(listener)
		let accepted = try #require(pending)
		#expect(try server.endpointsTCP(accepted).1 == tcpRemote)
		let next = try client.connectTCP(from: .init(address: tcpRemote.address, port: 49502), to: tcpLocal)
		tcpPump(&client, &server)
		#expect(try client.tcpState(next) == .established)
		#expect(try server.acceptTCP(listener) != nil)
	}

	@Test("Listener closure preserves accepted half-closes and resets queued ones", arguments: [false, true])
	func listenerScope(_ acceptBeforeClose: Bool) throws {
		var client = StackInterface(configuration: .nodeRuntime)
		var server = StackInterface(configuration: .nodeRuntime)
		try client.setAddresses([tcpRemote.address])
		try server.setAddresses([tcpLocal.address])
		let listener = try server.listenTCP(at: tcpLocal)
		let connection = try client.connectTCP(from: tcpRemote, to: tcpLocal)
		tcpPump(&client, &server)
		#expect(try client.sendTCP(connection, bytes: [7, 8, 9].span) == 3)
		try client.closeTCP(connection)
		tcpPump(&client, &server)
		let pending = try #require(server.tcpListeners[listener.index].pending.first)
		if acceptBeforeClose { #expect(try server.acceptTCP(listener) == pending) }
		try server.closeTCPListener(listener)
		if acceptBeforeClose {
			#expect(try server.tcpState(pending) == .closeWait)
			let request = try (server.receiveTCP(pending, maximumLength: nil)).tcpReadBytes()
			#expect(request == [7, 8, 9])
			#expect(try server.sendTCP(pending, bytes: [10].span) == 1)
			server.releaseTCP(pending)
		} else {
			#expect(throws: NetstackError.invalidSocket) { _ = try server.tcpState(pending) }
		}
		tcpPump(&server, &client)
		if acceptBeforeClose {
			let reply = try (client.receiveTCP(connection, maximumLength: nil)).tcpReadBytes()
			#expect(reply == [10])
			let state = server.tcpSockets[pending.index].connection.state
			#expect(state == .lastAck)
		} else {
			// gVisor and tailscale-rs reset an unaccepted connection; its request is not answered.
			#expect(try client.tcpState(connection) == .closed)
		}
		// A data-bearing FIN uses the existing 10 ms delayed ACK. Advance the
		// injected time so the reply is acknowledged before checking reclamation.
		tcpPump(&server, &client, now: .milliseconds(10))
		let released = server.tcpSockets[pending.index].released
		let receiveCapacity = server.tcpSockets[pending.index].connection.received.buffer.capacity
		let transmitCapacity = server.tcpSockets[pending.index].connection.transmitted.capacity
		#expect(released)
		#expect(receiveCapacity == 0)
		#expect(transmitCapacity == 0)
	}
}
