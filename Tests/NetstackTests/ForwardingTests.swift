// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Exit-node forwarding: the per-flow TCP and UDP handling gVisor
// provides Go Tailcat e00cdde's OnTCP/OnTCPForward/OnUDPForward (tailcat.go).
import BART
import Compatibility
import Testing
import Tunnel
import Wire

@testable import Netstack

/// A destination the stack does not own, reached through it as an exit node.
private let forwardedDestination = TCPEndpoint(address: .v4([93, 184, 216, 34]), port: 443)

@Suite("Exit-node forwarding at the interface")
struct ForwardingInterfaceTests {
	static var forwarding: NetstackConfiguration {
		var configuration = NetstackConfiguration.nodeRuntime
		configuration.forwarding = true
		return configuration
	}

	@Test("Without forwarding, a SYN to another address is dropped and no catch-all opens")
	func disabled() throws {
		var stack = StackInterface(configuration: .nodeRuntime)
		try stack.setAddresses([tcpLocal.address])
		#expect(throws: NetstackError.unaddressable) { try stack.listenTCPCatchAll(.forwarded) }
		#expect(throws: NetstackError.unaddressable) { try stack.openUDPFlowAcceptor() }
		#expect(stack.process(syn(to: forwardedDestination), now: .zero).count == 0)
	}

	@Test("With forwarding and no catch-all, a forwarded SYN is reset by its destination")
	func noCatchAll() throws {
		var stack = StackInterface(configuration: Self.forwarding)
		try stack.setAddresses([tcpLocal.address])
		let replies = stack.process(syn(to: forwardedDestination), now: .zero)
		try #require(replies.count == 1)
		let reply = try fields(replies[0])
		#expect(reply.rst && reply.source == forwardedDestination)
	}

	@Test("A forwarded catch-all accepts a connection bound to the destination the client addressed")
	func forwardedHandshake() throws {
		var client = StackInterface(configuration: .init())
		var server = StackInterface(configuration: Self.forwarding)
		try client.setAddresses([tcpRemote.address])
		try server.setAddresses([tcpLocal.address])
		let listener = try server.listenTCPCatchAll(.forwarded)
		let connection = try client.connectTCP(from: tcpRemote, to: forwardedDestination)
		tcpPump(&client, &server)
		#expect(try client.tcpState(connection) == .established)
		let handle = try #require(try server.acceptTCP(listener))
		let (local, remote) = try server.endpointsTCP(handle)
		#expect(local == forwardedDestination && remote == tcpRemote)
		#expect(try client.sendTCP(connection, bytes: [1, 2, 3].span) == 3)
		tcpPump(&client, &server)
		#expect(try server.receiveTCP(handle, maximumLength: nil).tcpReadBytes() == [1, 2, 3])
		// A local destination is not forwarded: it still gets the closed-port reset.
		let replies = server.process(syn(to: TCPEndpoint(address: tcpLocal.address, port: 9)), now: .zero)
		try #require(replies.count == 1)
		#expect(try fields(replies[0]).rst)
	}

	@Test("An unlistened-port catch-all takes ports without a listener; a listener keeps its own port")
	func unlistenedPorts() throws {
		var client = StackInterface(configuration: .init())
		var server = StackInterface(configuration: .nodeRuntime)
		try client.setAddresses([tcpRemote.address])
		try server.setAddresses([tcpLocal.address])
		let listener = try server.listenTCP(at: tcpLocal)
		let catchAll = try server.listenTCPCatchAll(.unlistened(tcpLocal.address))
		let other = TCPEndpoint(address: tcpLocal.address, port: 8443)
		_ = try client.connectTCP(from: tcpRemote, to: other)
		_ = try client.connectTCP(from: TCPEndpoint(address: tcpRemote.address, port: 49501), to: tcpLocal)
		tcpPump(&client, &server)
		let caught = try #require(try server.acceptTCP(catchAll))
		#expect(try server.endpointsTCP(caught).0 == other)
		let owned = try #require(try server.acceptTCP(listener))
		#expect(try server.endpointsTCP(owned).0 == tcpLocal)
		#expect(try server.acceptTCP(catchAll) == nil)
		// Closing the catch-all restores ordinary resets for unlistened ports.
		try server.closeTCPListener(catchAll)
		#expect(server.tcpCatchAllCount == 0)
		let replies = server.process(syn(to: other, sourcePort: 49502), now: .zero)
		try #require(replies.count == 1)
		#expect(try fields(replies[0]).rst)
	}

	@Test("A first datagram larger than the receive buffer opens no UDP flow and takes no backlog")
	func oversizedFirstDatagram() throws {
		var configuration = Self.forwarding
		configuration.tcpListenBacklog = 1
		configuration.udpBufferSize = 64
		var server = StackInterface(configuration: configuration)
		try server.setAddresses([tcpLocal.address])
		let acceptor = try server.openUDPFlowAcceptor()
		let target = UDPEndpoint(address: forwardedDestination.address, port: 53)
		for (port, count) in [(UInt16(5000), 65), (5001, 64)] {
			let source = UDPEndpoint(address: tcpRemote.address, port: port)
			let bytes = [UInt8](repeating: UInt8(count), count: count)
			_ = server.process(Packet.udpPacket(from: source, to: target, bytes: bytes), now: .zero)
		}
		let flow = try #require(try server.acceptUDPFlow(acceptor))
		#expect(flow.local == target && flow.remote.port == 5001)
		#expect(try server.receiveUDP(flow.handle)?.payload.udpBytes().count == 64)
		#expect(try server.acceptUDPFlow(acceptor) == nil)
	}

	@Test("A full catch-all backlog refuses with a reset")
	func backlog() throws {
		var configuration = Self.forwarding
		configuration.tcpListenBacklog = 1
		var server = StackInterface(configuration: configuration)
		try server.setAddresses([tcpLocal.address])
		_ = try server.listenTCPCatchAll(.forwarded)
		#expect(server.process(syn(to: forwardedDestination), now: .zero).count == 0)
		let replies = server.process(syn(to: forwardedDestination, sourcePort: 49501), now: .zero)
		try #require(replies.count == 1)
		#expect(try fields(replies[0]).rst)
	}
}

private func syn(to destination: TCPEndpoint, sourcePort: UInt16 = tcpRemote.port) -> Packet {
	var segment = TCPSegment(
		source: TCPEndpoint(address: tcpRemote.address, port: sourcePort),
		destination: destination
	)
	segment.flags = 0x02
	segment.sequence = tcpRemoteSequence
	segment.window = 65535
	return segment.encode([UInt8]().span)
}

private func fields(
	_ packet: borrowing Packet
) throws -> (
	source: TCPEndpoint, syn: Bool, ack: Bool, rst: Bool, sequence: UInt32
) {
	let bytes = packet.bytes
	let header = try IPv4HeaderView(bytes)
	let tcp = try TCPHeaderView(bytes.extracting(header.headerLength...))
	let source = TCPEndpoint(address: .v4(InlineArray { bytes[12 + $0] }), port: tcp.sourcePort)
	return (source, tcp.syn, tcp.ack, tcp.rst, tcp.sequenceNumber)
}

@Suite("Exit-node forwarding through the async stack", .timeLimit(.minutes(1)))
struct ForwardingAsyncTests {
	static let client: IPAddress = .v6([0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2])
	static let destination: IPAddress = .v6([0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0, 0, 8, 8, 8, 8])

	/// A forwarding stack whose output loops back to its input, so its own
	/// client address reaches destinations it does not own.
	private func withLoopback(_ body: @Sendable (UserspaceStack) async throws(NetstackError) -> Void) async {
		let stack = UserspaceStack(configuration: ForwardingInterfaceTests.forwarding)
		await withTaskGroup(of: Void.self) { group in
			group.addTask {
				do throws(NetstackError) { try await stack.run(clock: NetstackManualClock()) } catch {}
			}
			group.addTask {
				do throws(NetstackError) {
					while let packets = try await stack.receive() { try await stack.send(packets) }
				} catch {}
			}
			do throws(NetstackError) {
				try await stack.setAddresses([Self.client])
				try await body(stack)
			} catch {
				Issue.record(error)
			}
			group.cancelAll()
		}
	}

	@Test("Each client source opens its own UDP flow, bound to the destination it addressed")
	func udpFlows() async {
		await withLoopback { stack throws(NetstackError) in
			let target = UDPEndpoint(address: Self.destination, port: 53)
			try await stack.withUDPFlowAcceptor { acceptor throws(NetstackError) in
				for port: UInt16 in [5000, 5001] {
					let local = UDPEndpoint(address: Self.client, port: port)
					try await stack.withUDPSocket(at: local) { socket throws(NetstackError) in
						try await socket.send(Packet(Array("query \(port)".utf8).span), to: target)
						try await acceptor.withFlow { flow throws(NetstackError) in
							#expect(flow.localEndpoint == target)
							let first = try await flow.receive()
							#expect(first.remote == local)
							#expect(first.payload.udpBytes() == Array("query \(port)".utf8))
							try await flow.send(Packet(Array("answer \(port)".utf8).span), to: local)
							// A second datagram from the same source reaches the same flow.
							try await socket.send(Packet([1].span), to: target)
							#expect(try await flow.receive().payload.udpBytes() == [1])
						}
						let reply = try await socket.receive()
						#expect(reply.remote == target)
						#expect(reply.payload.udpBytes() == Array("answer \(port)".utf8))
					}
				}
			}
		}
	}

	@Test("A forwarded TCP stream carries bytes both ways and half-closes")
	func tcpStream() async {
		await withLoopback { stack throws(NetstackError) in
			let target = TCPEndpoint(address: Self.destination, port: 443)
			try await stack.withTCPCatchAllListener(.forwarded) { listener throws(NetstackError) in
				do {
					try await forwardedExchange(listener.acceptor, stack: stack, to: target)
				} catch let error as NetstackError {
					throw error
				} catch {
					Issue.record(error)
				}
			}
		}
	}

	private func forwardedExchange(
		_ listener: TCPAcceptor,
		stack: UserspaceStack,
		to target: TCPEndpoint
	) async throws {
		try await withThrowingTaskGroup(of: Void.self) { group in
			group.addTask {
				try await listener.withConnection { stream throws(NetstackError) in
					#expect(stream.localEndpoint == target)
					#expect(stream.remoteEndpoint.address == Self.client)
					var request: [UInt8] = []
					while let chunk = try await stream.receive() { request += chunk.udpBytes() }
					#expect(request == Array("forwarded".utf8))
					_ = try await stream.send(Packet(Array("reply".utf8).span))
					try await stream.finishSending()
				}
			}
			try await stack.withTCPConnection(from: TCPEndpoint(address: Self.client, port: 40000), to: target) {
				stream throws(NetstackError) in
				_ = try await stream.send(Packet(Array("forwarded".utf8).span))
				try await stream.finishSending()
				var reply: [UInt8] = []
				while let chunk = try await stream.receive() { reply += chunk.udpBytes() }
				#expect(reply == Array("reply".utf8))
			}
			try await group.waitForAll()
		}
	}
}
