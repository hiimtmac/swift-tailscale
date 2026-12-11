// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Tailscale
import Testing

@Suite("tailscale public socket examples and Swift error semantics", .timeLimit(.minutes(1)))
struct NodeSocketTests {
	@Test("lib.rs UDP example: send, receive, truncation, and empty datagram")
	func udp() async throws {
		try await TailscaleNode.withLocalTestRuntime { node in
			let local = try await SocketEndpoint(address: node.ipv4Address(), port: 1234)
			try await node.withUDPSocket(at: local) { socket throws(NodeError) in
				try await socket.send([1, 2, 3], to: local)
				let received = try await socket.receive(maximumLength: 2)
				#expect(received.payload == [1, 2])
				#expect(received.truncatedLength == 3)
				#expect(received.remote == local)
				try await socket.send([], to: local)
				let empty = try await socket.receive()
				#expect(empty.payload.isEmpty)
				#expect(empty.truncatedLength == nil)
			}
		}
	}

	@Test("Application error type survives scope teardown and the socket closes")
	func bodyError() async throws {
		try await TailscaleNode.withLocalTestRuntime { node in
			let local = try await SocketEndpoint(address: node.ipv4Address(), port: 1235)
			do throws(SocketScopeError<ApplicationFailure>) {
				try await node.withUDPSocket(at: local) { _ throws(ApplicationFailure) in
					throw .rejected(42)
				}
				Issue.record("Application error was swallowed")
			} catch {
				#expect(error == .body(.rejected(42)))
			}
			// Rebinding proves the throwing body released its socket.
			let sender = try await node.withUDPSocket(at: local) { $0.sender }
			await #expect(throws: NodeError.invalidSocket) { try await sender.send([1], to: local) }
		}
	}

	@Test("Binding and send errors reach the application")
	func operationErrors() async throws {
		try await TailscaleNode.withLocalTestRuntime { node in
			let address = try await node.ipv4Address()
			do throws(SocketScopeError<Never>) {
				try await node.withUDPSocket(at: SocketEndpoint(address: address, port: 0)) { _ in }
				Issue.record("Zero port bind was accepted")
			} catch {
				if case .operation(.unaddressable) = error {} else { Issue.record(error) }
			}
			let local = SocketEndpoint(address: address, port: 1236)
			try await node.withUDPSocket(at: local) { socket throws(NodeError) in
				do throws(NodeError) {
					try await socket.send([1], to: SocketEndpoint(address: IPAddress("fd7a::1"), port: 1236))
					Issue.record("Mixed-family send was accepted")
				} catch {
					#expect(error == .wrongIPVersion)
				}
			}
		}
	}

	@Test("tcp_echo example: duplex stream and half-close", arguments: [false, true])
	func tcp(ipv6: Bool) async throws {
		try await TailscaleNode.withLocalTestRuntime { node in
			let address = if ipv6 { try await node.ipv6Address() } else { try await node.ipv4Address() }
			let local = SocketEndpoint(address: address, port: 8000)
			try await node.withTCPListener(at: local) { listener in
				let acceptor = listener.acceptor
				async let server: Void = acceptor.withConnection { stream throws(NodeError) in
					let request = try await stream.receive()
					#expect(request == [1, 2, 3])
					try await stream.writeAll([4, 5, 6])
					let eof = try await stream.receive()
					#expect(eof == nil)
					try await stream.finishSending()
				}
				try await node.withTCPConnection(to: local) { stream throws(NodeError) in
					let emptyCount = try await stream.send([])
					#expect(emptyCount == 0)
					try await stream.writeAll([1, 2, 3])
					let response = try await stream.receive()
					#expect(response == [4, 5, 6])
					try await stream.finishSending()
					let eof = try await stream.receive()
					#expect(eof == nil)
				}
				try await server
			}
		}
	}

	@Test("Public TCP writes preserve bytes across partial sends and ring wrap", arguments: [false, true])
	func largeTCPWrites(ipv6: Bool) async throws {
		// Include the high position bits so repeating or skipping a whole ring
		// cannot accidentally reproduce the expected payload.
		let payload = (0..<65_537).map {
			UInt8(truncatingIfNeeded: ($0 &* 31) ^ ($0 >> 8) ^ ($0 >> 16))
		}
		try await TailscaleNode.withLocalTestRuntime { node in
			let address = if ipv6 { try await node.ipv6Address() } else { try await node.ipv4Address() }
			let local = SocketEndpoint(address: address, port: 8001)
			try await node.withTCPListener(at: local) { listener in
				let acceptor = listener.acceptor
				async let server: Void = acceptor.withConnection { stream throws(NodeError) in
					var received: [UInt8] = []
					while let bytes = try await stream.receive(maximumLength: 997) {
						received.append(contentsOf: bytes)
					}
					#expect(received == payload)
					try await stream.finishSending()
				}
				let sender = try await node.withTCPConnection(to: local) { stream throws(NodeError) in
					var source = payload
					let count = try await stream.send(source)
					#expect(count > 0 && count < source.count)
					// Mutation after send must not alter bytes already accepted by TCP.
					source[0] ^= 0xff
					try await stream.writeAll(Array(payload.dropFirst(count)))
					try await stream.writeAll([])
					try await stream.finishSending()
					#expect(try await stream.receive() == nil)
					return stream.sender
				}
				try await server
				await #expect(throws: NodeError.invalidSocket) { try await sender.send([1]) }
				await #expect(throws: NodeError.invalidSocket) { try await sender.writeAll([1]) }
				#expect(try await sender.send([]) == 0)
				try await sender.writeAll([])
			}
		}
	}
}

private enum ApplicationFailure: Error, Equatable {
	case rejected(Int)
}
