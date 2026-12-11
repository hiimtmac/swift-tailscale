// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Testing
import Tunnel

@testable import Netstack

/// Stacks with many sockets look connections up through 4-tuple hints. The
/// result must match a full scan, including after a 4-tuple is reused.
@Suite("TCP socket lookup with many connections")
struct TCPFlowHintTests {
	@Test("Every connection receives its own bytes, before and after 4-tuple reuse")
	func manyConnections() throws {
		var server = StackInterface(configuration: .nodeRuntime)
		try server.setAddresses([tcpLocal.address])
		let listener = try server.listenTCP(at: tcpLocal)
		var client = StackInterface(configuration: .nodeRuntime)
		try client.setAddresses([tcpRemote.address])
		let ports = (0..<24).map { UInt16(50000 + $0) }
		var clients = try ports.map { port throws(NetstackError) in
			try client.connectTCP(from: TCPEndpoint(address: tcpRemote.address, port: port), to: tcpLocal)
		}
		tcpPump(&client, &server)
		var accepted: [UInt16: TCPHandle] = [:]
		while let handle = try server.acceptTCP(listener) {
			try accepted[server.endpointsTCP(handle).1.port] = handle
		}
		#expect(accepted.count == ports.count)
		#expect(Self.exchange(&client, &server, clients, accepted, ports))
		let hinted = !server.tcpFlowHints.isEmpty
		#expect(hinted)

		// Close the first connection fully, then reopen its 4-tuple.
		try client.closeTCP(clients[0])
		try server.closeTCP(accepted[ports[0]]!)
		tcpPump(&client, &server, now: .seconds(1))
		client.releaseTCP(clients[0])
		server.releaseTCP(accepted[ports[0]]!)
		// TIME_WAIT keeps the 4-tuple for ten seconds after the close.
		tcpPump(&client, &server, now: .seconds(30))
		tcpPump(&client, &server, now: .seconds(60))
		clients[0] = try client.connectTCP(from: TCPEndpoint(address: tcpRemote.address, port: ports[0]), to: tcpLocal)
		tcpPump(&client, &server, now: .seconds(60))
		let reopened = try #require(try server.acceptTCP(listener))
		accepted[ports[0]] = reopened
		#expect(Self.exchange(&client, &server, clients, accepted, ports, now: .seconds(61)))
	}

	/// Sends each connection's port number and checks that only its peer reads it.
	private static func exchange(
		_ client: inout StackInterface,
		_ server: inout StackInterface,
		_ clients: [TCPHandle],
		_ accepted: [UInt16: TCPHandle],
		_ ports: [UInt16],
		now: Duration = .zero
	) -> Bool {
		do {
			for (index, port) in ports.enumerated() {
				let bytes: [UInt8] = [UInt8(port >> 8), UInt8(truncatingIfNeeded: port)]
				guard try client.sendTCP(clients[index], bytes: bytes.span) == 2 else { return false }
			}
			tcpPump(&client, &server, now: now)
			for port in ports {
				guard let handle = accepted[port],
					case .data(let bytes) = try server.readTCP(handle, maximumLength: nil, as: [UInt8].self),
					bytes == [UInt8(port >> 8), UInt8(truncatingIfNeeded: port)]
				else { return false }
			}
			return true
		} catch {
			return false
		}
	}
}
