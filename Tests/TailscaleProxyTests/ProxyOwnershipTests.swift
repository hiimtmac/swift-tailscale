// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NIOCore
import NIOEmbedded
import Synchronization
import Tailscale
import Testing

@_spi(AdapterSupport) @testable import TailscaleProxy
@Suite("Proxy admission and independent workspace ownership", .timeLimit(.minutes(1)))
struct ProxyOwnershipTests {
	@Test("Admission includes queued sockets and remains closed after shutdown")
	func admission() throws(any Error) {
		let registry = ProxyConnections(maximum: 1)
		let first = EmbeddedChannel()
		let overflow = EmbeddedChannel()
		#expect(registry.insert(first))
		#expect(!registry.insert(overflow))
		#expect(registry.state.withLock { $0.channels.count } == 1)
		#expect(registry.stop().count == 1)
		first.embeddedEventLoop.run()
		overflow.embeddedEventLoop.run()
		#expect(registry.state.withLock { $0.channels.isEmpty })
		let later = EmbeddedChannel()
		#expect(!registry.insert(later))
		later.embeddedEventLoop.run()
	}

	@Test("Independent nodes can serve the same overlay endpoint without cross-routing")
	func workspaces() async throws(any Error) {
		try await ProxyFixture.withProxy(protocol: .httpConnect) { firstNode, firstProxy, firstAddress, firstLoops in
			try await ProxyFixture.withProxy(protocol: .httpConnect) {
				secondNode,
				secondProxy,
				secondAddress,
				secondLoops in
				#expect(firstProxy.credentials.username != secondProxy.credentials.username)
				#expect(firstProxy.credentials.password != secondProxy.credentials.password)
				let endpoint = try await SocketEndpoint(address: firstNode.ipv4Address(), port: 9012)
				#expect(try await secondNode.ipv4Address() == endpoint.address)
				try await firstNode.withTCPListener(at: endpoint) { firstListener in
					try await secondNode.withTCPListener(at: endpoint) { secondListener in
						let firstAcceptor = firstListener.acceptor
						let secondAcceptor = secondListener.acceptor
						async let one: Void = firstAcceptor.withConnection { stream in
							while let _ = try await stream.receive() {}
							try await stream.writeAll(Array("workspace one".utf8))
							try await stream.finishSending()
						}
						async let two: Void = secondAcceptor.withConnection { stream in
							while let _ = try await stream.receive() {}
							try await stream.writeAll(Array("workspace two".utf8))
							try await stream.finishSending()
						}
						let first = try await ProxyFixture.connect(to: firstAddress, on: firstLoops)
						try await first.executeThenClose { input, output in
							try await output.write(
								ProxyFixture.request(
									protocol: .httpConnect,
									credentials: firstProxy.credentials,
									host: endpoint.address.description,
									port: endpoint.port
								)
							)
							try await first.channel.writeAndFlush(ByteBuffer()).get()
							try await first.channel.close(mode: .output).get()
							var text = ""
							for try await bytes in input {
								text += String(decoding: bytes.readableBytesView, as: UTF8.self)
							}
							#expect(text.hasSuffix("workspace one"))
						}
						try await one
						await firstProxy.shutdown()
						let second = try await ProxyFixture.connect(to: secondAddress, on: secondLoops)
						try await second.executeThenClose { input, output in
							try await output.write(
								ProxyFixture.request(
									protocol: .httpConnect,
									credentials: secondProxy.credentials,
									host: endpoint.address.description,
									port: endpoint.port
								)
							)
							try await second.channel.writeAndFlush(ByteBuffer()).get()
							try await second.channel.close(mode: .output).get()
							var text = ""
							for try await bytes in input {
								text += String(decoding: bytes.readableBytesView, as: UTF8.self)
							}
							#expect(text.hasSuffix("workspace two"))
						}
						try await two
					}
				}
			}
		}
	}

	@Test(
		"Cancellation joins an established connection and permits a fresh listener",
		arguments: ProxyProtocol.allCases
	)
	func cancellation(protocolKind: ProxyProtocol) async throws(any Error) {
		try await ProxyFixture.withProxy(protocol: protocolKind) { node, original, originalAddress, loops in
			let cancelled = LocalProxy(protocol: protocolKind)
			let (ready, signal) = AsyncStream<SocketAddress>.makeStream(bufferingPolicy: .bufferingNewest(1))
			defer { signal.finish() }
			let endpoint = try await SocketEndpoint(address: node.ipv4Address(), port: 9014)
			let port = try await node.withTCPListener(at: endpoint) { listener in
				try await withThrowingTaskGroup(of: Void.self) { group in
					defer { group.cancelAll() }
					group.addTask {
						do {
							try await cancelled.run(node: node, on: loops) {
								signal.yield($0)
							}
						} catch {
							// Cancellation may race the listener's socket closure.
							if !Task.isCancelled { throw error }
						}
					}
					var readiness = ready.makeAsyncIterator()
					let address = try #require(await readiness.next())
					let acceptor = listener.acceptor
					async let server: Void = acceptor.withConnection { stream in
						try await stream.writeAll([99])
						do throws(NodeError) {
							while let _ = try await stream.receive() {}
						} catch {
							// Scope cancellation can abort TCP instead of sending FIN.
							#expect(error == .connectionReset)
						}
					}
					let client = try await ProxyFixture.connect(to: address, on: loops)
					try await client.executeThenClose { input, output in
						try await output.write(
							ProxyFixture.request(
								protocol: protocolKind,
								credentials: cancelled.credentials,
								host: endpoint.address.description,
								port: endpoint.port
							)
						)
						var iterator = input.makeAsyncIterator()
						var greeting = ByteBuffer()
						let expectedCount =
							protocolKind == .socks5 ? 15 : "HTTP/1.1 200 Connection Established\r\n\r\n".utf8.count + 1
						while greeting.readableBytes < expectedCount {
							let bytes = try #require(try await iterator.next())
							greeting.writeImmutableBuffer(bytes)
						}
						#expect(greeting.getInteger(at: expectedCount - 1, as: UInt8.self) == 99)
						group.cancelAll()
						try await group.waitForAll()
						#expect(try await iterator.next() == nil)
					}
					try await server
					return UInt16(address.port!)
				}
			}
			let restarted = LocalProxy(protocol: protocolKind)
			let (restartedReady, restartedSignal) = AsyncStream<SocketAddress>.makeStream(
				bufferingPolicy: .bufferingNewest(1)
			)
			defer { restartedSignal.finish() }
			#expect(restarted.credentials.password != cancelled.credentials.password)
			try await withThrowingTaskGroup(of: Void.self) { group in
				defer { group.cancelAll() }
				group.addTask {
					defer { restartedSignal.finish() }
					try await restarted.run(node: node, on: loops, port: port) {
						restartedSignal.yield($0)
					}
				}
				var readiness = restartedReady.makeAsyncIterator()
				#expect(await readiness.next()?.port == Int(port))
				await restarted.shutdown()
				try await group.waitForAll()
			}
			// The original proxy and independently owned node still accept work.
			let client = try await ProxyFixture.connect(to: originalAddress, on: loops)
			try await client.executeThenClose { input, output in
				try await output.write(
					ProxyFixture.request(
						protocol: protocolKind,
						credentials: original.credentials,
						host: "missing.invalid",
						port: 80
					)
				)
				var response = ByteBuffer()
				for try await bytes in input { response.writeImmutableBuffer(bytes) }
				#expect(response.readableBytes > 0)
			}
		}
	}
}
