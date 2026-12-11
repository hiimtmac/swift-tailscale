// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Testing

@testable import Netstack
@testable import Tailscale

@Suite("Node shutdown releases public socket work", .timeLimit(.minutes(1)))
struct NodeShutdownSocketTests {
	@Test("Pending UDP receive ends with stopped")
	func udpReceive() async throws {
		try await TailscaleNode.withLocalTestRuntime { node in
			let stack = try #require(await node.stack)
			let local = try await SocketEndpoint(address: node.ipv4Address(), port: 4331)
			await withTaskGroup(of: Void.self) { work in
				work.addTask {
					await #expect(throws: SocketScopeError<NodeError>.body(.stopped)) {
						try await node.withUDPSocket(at: local) { socket throws(NodeError) in
							_ = try await socket.receive()
						}
					}
				}
				while await stack.socketWaiterCount == 0 { await Task.yield() }
				await node.shutdown()
			}
			#expect(await stack.socketWaiterCount == 0)
			#expect(await stack.openUDPSocketCount == 0)
		}
	}

	@Test("Pending TCP accept ends with stopped")
	func tcpAccept() async throws {
		try await TailscaleNode.withLocalTestRuntime { node in
			let stack = try #require(await node.stack)
			let local = try await SocketEndpoint(address: node.ipv4Address(), port: 4332)
			await withTaskGroup(of: Void.self) { work in
				work.addTask {
					await #expect(throws: SocketScopeError<SocketScopeError<Never>>.body(.operation(.stopped))) {
						try await node.withTCPListener(at: local) { listener throws(SocketScopeError<Never>) in
							try await listener.withConnection { _ in Issue.record("Unexpected connection") }
						}
					}
				}
				while await stack.socketWaiterCount == 0 { await Task.yield() }
				await node.shutdown()
			}
			#expect(await stack.socketWaiterCount == 0)
			#expect(await stack.openTCPSocketCount == 0)
		}
	}

	@Test("Pending TCP connect ends with stopped")
	func tcpConnect() async throws {
		try await TailscaleNode.withLocalTestRuntime { node in
			let stack = try #require(await node.stack)
			let remote = try SocketEndpoint(address: IPAddress("100.64.0.99"), port: 4333)
			await withTaskGroup(of: Void.self) { work in
				work.addTask {
					await #expect(throws: SocketScopeError<Never>.operation(.stopped)) {
						try await node.withTCPConnection(to: remote) { _ in Issue.record("Unexpected connection") }
					}
				}
				while await stack.socketWaiterCount == 0 { await Task.yield() }
				await node.shutdown()
			}
			#expect(await stack.socketWaiterCount == 0)
			#expect(await stack.openTCPSocketCount == 0)
		}
	}

	@Test("Blocked TCP read and write end with stopped", arguments: [false, true])
	func tcpStream(writing: Bool) async throws {
		try await TailscaleNode.withLocalTestRuntime { node in
			let stack = try #require(await node.stack)
			let local = try await SocketEndpoint(address: node.ipv4Address(), port: 4334)
			let clientReady = NodeShutdownGate()
			let peerReady = NodeShutdownGate()
			let releasePeer = NodeShutdownGate()
			try await node.withTCPListener(at: local) { listener in
				let acceptor = listener.acceptor
				try await withThrowingTaskGroup(of: Void.self) { work async throws(any Error) in
					work.addTask {
						try await acceptor.withConnection { _ in
							await peerReady.open()
							await releasePeer.wait()
						}
					}
					work.addTask {
						await #expect(throws: SocketScopeError<NodeError>.body(.stopped)) {
							try await node.withTCPConnection(to: local) { stream throws(NodeError) in
								await clientReady.open()
								if writing {
									// The peer intentionally does not read: exceed both socket
									// buffers to suspend writeAll under real backpressure.
									try await stream.writeAll([UInt8](repeating: 7, count: 1 << 20))
								} else {
									_ = try await stream.receive()
								}
							}
						}
					}
					await clientReady.wait()
					await peerReady.wait()
					while await stack.socketWaiterCount == 0 { await Task.yield() }
					await node.shutdown()
					await releasePeer.open()
					try await work.waitForAll()
				}
			}
			#expect(await stack.socketWaiterCount == 0)
			#expect(await stack.openTCPSocketCount == 0)
		}
	}
}
