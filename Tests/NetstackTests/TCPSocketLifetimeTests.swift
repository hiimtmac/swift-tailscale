// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Approved divergences N5/N6 from smoltcp 0.14.0: Sources/Netstack/Netstack.docc/TCPStreams.md.
import BART
import Compatibility
import Testing
import Tunnel

@testable import Netstack

@Suite("TCP socket lifetime")
struct TCPSocketLifetimeTests {
	static let server = TCPEndpoint(address: tcpLocal.address, port: 8000)

	static func stack(
		_ address: IPAddress,
		_ configuration: NetstackConfiguration = .nodeRuntime
	) throws -> StackInterface {
		var stack = StackInterface(configuration: configuration)
		try stack.setAddresses([address])
		return stack
	}

	/// Delivers every packet `from` emits to `to`, discarding the replies.
	static func deliver(
		_ from: inout StackInterface,
		to: inout StackInterface,
		now: Duration
	) -> Int {
		var packets = from.pollTCP(now: now)
		for index in 0..<packets.count {
			_ = to.process(Packet.take(from: &packets[index]), now: now)
		}
		return packets.count
	}

	@Test("A retransmitted SYN reaches its SYN_RECEIVED socket, not a lower listener slot")
	func retransmittedSYN() throws {
		var client = try Self.stack(tcpRemote.address)
		var server = try Self.stack(tcpLocal.address)
		let listener = try server.listenTCP(at: Self.server)
		// Complete and fully close one connection so the listener's next
		// placeholder reuses the lowest slot, ahead of the next handshake.
		let first = try client.connectTCP(from: .init(address: tcpRemote.address, port: 49600), to: Self.server)
		tcpPump(&client, &server)
		let accepted = try #require(try server.acceptTCP(listener))
		try client.closeTCP(first)
		tcpPump(&client, &server)
		try server.closeTCP(accepted)
		tcpPump(&server, &client)
		server.releaseTCP(accepted)
		_ = server.pollTCP(now: .zero)

		let second = try client.connectTCP(from: .init(address: tcpRemote.address, port: 49601), to: Self.server)
		#expect(Self.deliver(&client, to: &server, now: .zero) == 1)
		// Lose the SYN-ACK, then let the client retransmit its SYN.
		_ = server.pollTCP(now: .zero)
		#expect(Self.deliver(&client, to: &server, now: .seconds(2)) == 1)
		let handshakes = (0..<server.tcpSockets.count).count {
			server.tcpSockets[$0].connection.state == .synReceived
		}
		#expect(handshakes == 1)
		tcpPump(&client, &server, now: .seconds(4))
		#expect(try client.tcpState(second) == .established)
		let stream = try #require(try server.acceptTCP(listener))
		#expect(try client.sendTCP(second, bytes: [1, 2, 3].span) == 3)
		tcpPump(&client, &server, now: .seconds(4))
		#expect(try server.receiveTCP(stream, maximumLength: nil).tcpReadBytes() == [1, 2, 3])
	}

	@Test("A released connection whose peer vanished is reclaimed", arguments: [false, true])
	func vanishedPeer(finWait2: Bool) throws {
		var client = try Self.stack(tcpRemote.address)
		var server = try Self.stack(tcpLocal.address)
		let listener = try server.listenTCP(at: Self.server)
		let connection = try client.connectTCP(from: tcpRemote, to: Self.server)
		tcpPump(&client, &server)
		_ = try #require(try server.acceptTCP(listener))
		if finWait2 {
			// The peer acknowledges our FIN and then disappears.
			try client.closeTCP(connection)
			tcpPump(&client, &server)
			client.releaseTCP(connection)
			#expect(Self.socketState(client, remote: Self.server) == .finWait2)
		} else {
			client.releaseTCP(connection)
		}
		var now = Duration.zero
		for _ in 0..<64 where Self.socketState(client, remote: Self.server) != nil {
			now = client.nextTCPDeadline.map { max(now, $0) } ?? now + .seconds(1)
			_ = client.pollTCP(now: now)
		}
		#expect(Self.socketState(client, remote: Self.server) == nil)
		// FIN_WAIT_2's limit starts at the first poll after release (one second here).
		#expect(now <= .seconds(finWait2 ? 61 : 600))
	}

	@Test("smoltcp's default keeps retransmitting a released connection's FIN")
	func unboundedByDefault() throws {
		var client = try Self.stack(tcpRemote.address, NetstackConfiguration())
		var server = try Self.stack(tcpLocal.address, NetstackConfiguration())
		_ = try server.listenTCP(at: Self.server)
		let connection = try client.connectTCP(from: tcpRemote, to: Self.server)
		tcpPump(&client, &server)
		client.releaseTCP(connection)
		var now = Duration.zero
		for _ in 0..<64 {
			now = client.nextTCPDeadline.map { max(now, $0) } ?? now + .seconds(1)
			_ = client.pollTCP(now: now)
		}
		#expect(Self.socketState(client, remote: Self.server) == .finWait1)
	}

	static func socketState(
		_ stack: borrowing StackInterface,
		remote: TCPEndpoint
	) -> TCPState? {
		for index in 0..<stack.tcpSockets.count where stack.tcpSockets[index].connection.remote == remote {
			return stack.tcpSockets[index].connection.state
		}
		return nil
	}
}
