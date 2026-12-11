// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Testing

@testable import Netstack
@testable import Tailscale

@Suite("Public node native Swift cancellation", .timeLimit(.minutes(1)))
struct NodeCancellationTests {
	@Test("Cancellation releases a pending UDP receive or TCP accept", arguments: [false, true])
	func pendingSocket(tcp: Bool) async throws {
		try await TailscaleNode.withLocalTestRuntime { node in
			let stack = try #require(await node.stack)
			let local = try await SocketEndpoint(address: node.ipv4Address(), port: 4321)
			await withTaskGroup(of: Void.self) { waiting in
				waiting.addTask {
					do {
						if tcp {
							try await node.withTCPListener(at: local) { listener throws(SocketScopeError<Never>) in
								try await listener.withConnection { _ in
									Issue.record("No client should have connected")
								}
							}
						} else {
							try await node.withUDPSocket(at: local) { socket throws(NodeError) in
								_ = try await socket.receive()
							}
						}
						Issue.record("Pending socket work returned without cancellation")
					} catch let error as SocketScopeError<NodeError> {
						#expect(error == .body(.cancelled))
					} catch let error as SocketScopeError<SocketScopeError<Never>> {
						#expect(error == .body(.operation(.cancelled)))
					} catch {
						Issue.record(error)
					}
				}
				while await stack.socketWaiterCount == 0 { await Task.yield() }
				waiting.cancelAll()
			}
			#expect(await stack.socketWaiterCount == 0)
			if tcp {
				#expect(await stack.openTCPSocketCount == 0)
				try await node.withTCPListener(at: local) { _ in }
			} else {
				try await node.withUDPSocket(at: local) { _ in }
			}
			#expect(await node.state.phase == .running)
		}
	}

	@Test("Cancelling a public TCP writer releases backpressure and its array")
	func blockedTCPWrite() async throws {
		try await TailscaleNode.withLocalTestRuntime { node in
			let stack = try #require(await node.stack)
			let local = try await SocketEndpoint(address: node.ipv4Address(), port: 4322)
			let (accepted, ready) = AsyncStream<Void>.makeStream()
			let (releases, release) = AsyncStream<Void>.makeStream()
			defer {
				ready.finish()
				release.finish()
			}
			try await node.withTCPListener(at: local) { listener in
				let acceptor = listener.acceptor
				async let server: Void = acceptor.withConnection { _ in
					ready.yield()
					// Keep the socket alive without draining its receive ring.
					for await _ in releases {}
				}
				try await node.withTCPConnection(to: local) { stream in
					var iterator = accepted.makeAsyncIterator()
					_ = await iterator.next()
					let sender = stream.sender
					await withTaskGroup(of: Void.self) { writers in
						writers.addTask {
							do throws(NodeError) {
								try await sender.writeAll([UInt8](repeating: 0x5a, count: 1_048_576))
								Issue.record("A full peer receive ring did not suspend the writer")
							} catch {
								#expect(error == .cancelled)
							}
						}
						while await stack.socketWaiterCount == 0 { await Task.yield() }
						writers.cancelAll()
					}
					#expect(await stack.socketWaiterCount == 0)
				}
				release.finish()
				try await server
			}
			#expect(await stack.openTCPSocketCount == 0)
		}
	}

	@Test("An async-let service is cancelled and joined on lexical scope exit")
	func asyncLet() async throws {
		let node = try TailscaleNode()
		do {
			async let _: Void = node.run { owner throws(NodeError) in
				await owner.publishAuthorization(.authorized)
				await owner.waitForStopRequest()
			}
			#expect(try await node.authorization() == .authorized)
			// Intentionally leave service unawaited: native async-let scope exit
			// must cancel and join it, not strand an unstructured node task.
		}
		#expect(await node.phase == .stopped)
		await #expect(throws: NodeError.cancelled) { try await node.authorization() }
	}

	@Test("Already-cancelled callers still join explicit shutdown")
	func cancelledShutdown() async throws {
		let node = try TailscaleNode()
		try await withThrowingTaskGroup(of: Void.self) { group async throws(any Error) in
			group.addTask {
				try await node.run { owner throws(NodeError) in
					await owner.publishAuthorization(.authorized)
					await owner.waitForStopRequest()
				}
			}
			#expect(try await node.authorization() == .authorized)
			await withTaskGroup(of: Void.self) { callers in
				callers.cancelAll()
				callers.addTask {
					await node.shutdown()
					#expect(Task.isCancelled)
					#expect(await node.phase == .stopped)
				}
			}
		}
	}
}
