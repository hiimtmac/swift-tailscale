// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Tailscale
import Testing

// Application feasibility probes, not ports of Rust unit tests or production
// HTTP/framework adapters. Only public Tailscale operations cross the boundary.
@Suite("Core application byte-stream acceptance", .timeLimit(.minutes(1)))
struct NodeApplicationProbeTests {
	@Test("Concurrent HTTP-shaped clients retain authority, stream large bodies and leave the shared node running")
	func clients() async throws {
		try await TailscaleNode.withLocalTestRuntime { node in
			let authority = try await node.selfNode().fullyQualifiedName()
			let local = try await SocketEndpoint(address: node.ipv4Address(), port: 8088)
			try await node.withTCPListener(at: local) { listener in
				let acceptor = listener.acceptor
				try await withThrowingTaskGroup(of: Void.self) { clients in
					defer { clients.cancelAll() }
					for _ in 0..<2 {
						clients.addTask {
							try await acceptor.withConnection { try await serve($0, authority: authority) }
						}
						clients.addTask { try await request(node, authority: authority, port: local.port) }
					}
					try await clients.waitForAll()
				}
				// A completed client's connection scope does not close the listener
				// or the shared node. A fresh client can use the same service.
				async let server: Void = acceptor.withConnection { try await serve($0, authority: authority) }
				try await request(node, authority: authority, port: local.port)
				try await server
			}
			#expect(await node.state.phase == .running)
		}
	}

	@Test("An accepted stream survives listener closure; the stale acceptor cannot accept again")
	func listenerLifetime() async throws {
		try await TailscaleNode.withLocalTestRuntime { node in
			let local = try await SocketEndpoint(address: node.ipv4Address(), port: 8089)
			let (listeners, publish) = AsyncStream<TCPAcceptor>.makeStream()
			let accepted = NodeShutdownGate()
			let closed = NodeShutdownGate()
			defer { publish.finish() }
			try await withThrowingTaskGroup(of: Void.self) { clients in
				defer { clients.cancelAll() }
				clients.addTask {
					try await node.withTCPListener(at: local) { listener in
						publish.yield(listener.acceptor)
						await accepted.wait()
					}
					await closed.open()
				}
				var iterator = listeners.makeAsyncIterator()
				let acceptor = try #require(await iterator.next())
				clients.addTask {
					try await acceptor.withConnection { stream throws(NodeError) in
						await accepted.open()
						await closed.wait()
						#expect(try await stream.receive() == [1, 2, 3])
						try await stream.writeAll([4, 5, 6])
						try await stream.finishSending()
						#expect(try await stream.receive() == nil)
					}
				}
				try await node.withTCPConnection(to: local) { stream throws(NodeError) in
					await closed.wait()
					try await stream.writeAll([1, 2, 3])
					#expect(try await stream.receive() == [4, 5, 6])
					#expect(try await stream.receive() == nil)
					try await stream.finishSending()
				}
				try await clients.waitForAll()
				await #expect(throws: SocketScopeError<Never>.operation(.invalidSocket)) {
					try await acceptor.withConnection { _ in }
				}
			}
			#expect(await node.state.phase == .running)
		}
	}

	private func request(
		_ node: TailscaleNode,
		authority: String,
		port: UInt16
	) async throws {
		try await node.withTCPConnection(to: authority, port: port) { stream throws(NodeError) in
			let header = Array("POST /probe HTTP/1.1\r\nHost: \(authority)\r\nContent-Length: 131072\r\n\r\n".utf8)
			// Force framing across writes. The receive API must not pretend these
			// are packet boundaries; readers assemble exactly the required bytes.
			for byte in header { try await stream.writeAll([byte]) }
			try await stream.writeAll(Array(repeating: 0xA5, count: 131_072))
			try await stream.finishSending()
			let response = Array("HTTP/1.1 200 OK\r\nContent-Length: 131072\r\n\r\n".utf8)
			#expect(try await stream.readProbeBytes(response.count) == response)
			#expect(try await stream.readProbeBytes(131_072) == Array(repeating: 0x5A, count: 131_072))
			#expect(try await stream.receive() == nil)
		}
	}

	private func serve(
		_ stream: borrowing TCPStream,
		authority: String
	) async throws(NodeError) {
		let header = Array("POST /probe HTTP/1.1\r\nHost: \(authority)\r\nContent-Length: 131072\r\n\r\n".utf8)
		#expect(try await stream.readProbeBytes(header.count) == header)
		#expect(try await stream.readProbeBytes(131_072) == Array(repeating: 0xA5, count: 131_072))
		#expect(try await stream.receive() == nil)
		try await stream.writeAll(Array("HTTP/1.1 200 OK\r\nContent-Length: 131072\r\n\r\n".utf8))
		try await stream.writeAll(Array(repeating: 0x5A, count: 131_072))
		try await stream.finishSending()
	}
}

extension TCPStream {
	fileprivate borrowing func readProbeBytes(_ count: Int) async throws(NodeError) -> [UInt8] {
		var bytes: [UInt8] = []
		while bytes.count < count {
			guard let part = try await receive(maximumLength: min(997, count - bytes.count)) else {
				throw .connectionReset
			}
			bytes.append(contentsOf: part)
		}
		return bytes
	}
}
