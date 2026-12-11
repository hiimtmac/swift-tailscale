// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// ts_netstack_smoltcp::netcore::socket_impl::tcp::listener.
import Compatibility
import Testing
import Tunnel
import Wire

@testable import Netstack

@Suite("ts_netstack_smoltcp::netcore::socket_impl::tcp::listener")
struct TCPListenerTests {
	@Test("CLOSE_WAIT before accept retains EOF; the replacement accepts a later connection", arguments: [false, true])
	func closedBeforeAccept(_ bounded: Bool) throws {
		var client = StackInterface(configuration: .init())
		var server = StackInterface(configuration: bounded ? .nodeRuntime : .init())
		try client.setAddresses([tcpRemote.address])
		try server.setAddresses([tcpLocal.address])
		let listener = try server.listenTCP(at: tcpLocal)
		let connection = try client.connectTCP(from: tcpRemote, to: tcpLocal)
		tcpPump(&client, &server)
		try client.closeTCP(connection)
		tcpPump(&client, &server)
		let firstPending = try server.acceptTCP(listener)
		let first = try #require(firstPending)
		#expect(try server.tcpState(first) == .closeWait)
		switch try server.receiveTCP(first, maximumLength: nil) {
		case .finished: break
		default: Issue.record("An empty half-close must produce EOF after accept")
		}
		server.releaseTCP(first)
		tcpPump(&client, &server)
		let next = try client.connectTCP(
			from: .init(address: tcpRemote.address, port: 49501),
			to: tcpLocal
		)
		tcpPump(&client, &server)
		let pending = try server.acceptTCP(listener)
		let accepted = try #require(pending)
		#expect(try client.tcpState(next) == .established)
		#expect(try server.tcpState(accepted) == .established)
		#expect(try server.endpointsTCP(accepted).1.port == 49501)
	}

	@Test("Listener close preserves accepted streams and closes only queued sockets")
	func listenerScope() throws {
		var client = StackInterface(configuration: .init())
		var server = StackInterface(configuration: .init())
		try client.setAddresses([tcpRemote.address])
		try server.setAddresses([tcpLocal.address])
		let listener = try server.listenTCP(at: tcpLocal)
		let connection = try client.connectTCP(from: tcpRemote, to: tcpLocal)
		tcpPump(&client, &server)
		let pending = try server.acceptTCP(listener)
		let accepted = try #require(pending)
		try server.closeTCPListener(listener)
		#expect(try server.tcpState(accepted) == .established)
		#expect(try client.sendTCP(connection, bytes: [1, 2, 3].span) == 3)
		tcpPump(&client, &server)
		let received = try (server.receiveTCP(accepted, maximumLength: nil)).tcpReadBytes()
		#expect(received == [1, 2, 3])
		#expect(throws: NetstackError.invalidSocket) { _ = try server.acceptTCP(listener) }
	}

	@Test("Reset half-open sockets are removed so a replacement listener remains reachable")
	func halfOpenReset() throws {
		var server = StackInterface(configuration: .init())
		try server.setAddresses([tcpLocal.address])
		let listener = try server.listenTCP(at: tcpLocal)
		var syn = TCPSegment(source: tcpRemote, destination: tcpLocal)
		syn.flags = 2
		syn.sequence = tcpRemoteSequence
		_ = server.process(syn.encode(Span()), now: .zero)
		let synack = server.pollTCP(now: .zero)
		#expect(synack.count == 1)
		#expect(server.nextFragmentID == 4)
		var reset = syn
		reset.flags = 4
		reset.sequence &+= 1
		_ = server.process(reset.encode(Span()), now: .zero)
		#expect(try server.acceptTCP(listener) == nil)
		_ = server.process(syn.encode(Span()), now: .zero)
		let replacement = server.pollTCP(now: .zero)
		#expect(replacement.count == 1)
		#expect(server.tcpListeners[listener.index].pending.count == 1)
	}

	@Test("Rejected endpoints and stale generations")
	func endpointsAndOwnership() throws {
		var stack = StackInterface(configuration: .init())
		let zero = TCPEndpoint(address: tcpLocal.address, port: 0)
		#expect(throws: NetstackError.unaddressable) { _ = try stack.listenTCP(at: zero) }
		#expect(throws: NetstackError.unaddressable) {
			_ = try stack.connectTCP(from: zero, to: tcpRemote)
		}
		#expect(throws: NetstackError.unaddressable) {
			_ = try stack.connectTCP(from: tcpLocal, to: zero)
		}
		let listener = try stack.listenTCP(at: tcpLocal)
		try stack.closeTCPListener(listener)
		let replacement = try stack.listenTCP(at: tcpLocal)
		#expect(replacement != listener)
		#expect(throws: NetstackError.invalidSocket) { _ = try stack.acceptTCP(listener) }
	}
}

func tcpPump(
	_ first: inout StackInterface,
	_ second: inout StackInterface,
	now: Duration = .zero
) {
	for _ in 0..<64 {
		let count =
			TCPListenerTests.tcpTransfer(&first, &second, now: now)
			+ TCPListenerTests.tcpTransfer(&second, &first, now: now)
		if count == 0 { return }
	}
	Issue.record("TCP pair did not settle")
}

extension TCPListenerTests {
	fileprivate static func tcpTransfer(
		_ first: inout StackInterface,
		_ second: inout StackInterface,
		now: Duration
	) -> Int {
		var packets = first.pollTCP(now: now)
		for index in 0..<packets.count {
			var replies = second.process(Packet.take(from: &packets[index]), now: now)
			for index in 0..<replies.count {
				_ = first.process(Packet.take(from: &replies[index]), now: now)
			}
		}
		return packets.count
	}
}
