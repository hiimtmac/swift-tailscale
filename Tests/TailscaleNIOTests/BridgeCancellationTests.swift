// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NIOCore
import NIOPosix
import Tailscale
import Testing

@_spi(AdapterSupport) @testable import TailscaleNIO
@Suite("TCP bridge cancellation and establishment failures", .timeLimit(.minutes(1)))
struct BridgeCancellationTests {
	@Test("Cancellation while the body runs reports cancellation")
	func cancellationDuringBody() async throws(any Error) {
		let loops = MultiThreadedEventLoopGroup(numberOfThreads: 1)
		do {
			try await BridgeNodeFixture.withNode { node in
				let endpoint = try await SocketEndpoint(address: node.ipv4Address(), port: 8092)
				try await node.withTCPListener(at: endpoint) { listener in
					let acceptor = listener.acceptor
					try await withThrowingTaskGroup(of: Void.self) { peers in
						defer { peers.cancelAll() }
						peers.addTask {
							// A silent peer keeps the bridged connection open.
							try await node.withTCPConnection(to: endpoint) { stream in
								_ = try await stream.receive()
							}
						}
						let (entered, signal) = AsyncStream<Void>.makeStream(bufferingPolicy: .bufferingNewest(1))
						let failure = await withTaskGroup(of: SocketScopeError<ChannelBridgeFailure>?.self) { scope in
							scope.addTask {
								do throws(SocketScopeError<ChannelBridgeFailure>) {
									try await acceptor.withConnection { stream throws(ChannelBridgeFailure) in
										try await TCPChannelBridge().withChannel(
											stream: stream,
											on: loops.next(),
											setup: { $0.eventLoop.makeSucceededFuture($0) },
											body: { _ in
												signal.yield(())
												let (never, keep) = AsyncStream<Void>.makeStream()
												defer { keep.finish() }
												for await _ in never {}
											}
										)
									}
									return nil
								} catch {
									return error
								}
							}
							var iterator = entered.makeAsyncIterator()
							_ = await iterator.next()
							scope.cancelAll()
							return await scope.next() ?? nil
						}
						guard case .body(.cancelled) = failure else {
							Issue.record("the scope did not report cancellation")
							return
						}
					}
				}
			}
		} catch {
			try await loops.shutdownGracefully()
			throw error
		}
		try await loops.shutdownGracefully()
	}

	@Test("Cancellation joins blocked I/O; later connections still work", arguments: [false, true])
	func cancel(write: Bool) async throws(any Error) {
		let loops = MultiThreadedEventLoopGroup(numberOfThreads: 1)
		do {
			try await BridgeNodeFixture.withNode { node in
				let endpoint = try await SocketEndpoint(address: node.ipv4Address(), port: 8091)
				try await node.withTCPListener(at: endpoint) { listener in
					let acceptor = listener.acceptor
					let (ready, signal) = AsyncStream<any Channel>.makeStream(bufferingPolicy: .bufferingNewest(1))
					await withTaskGroup(of: Void.self) { group in
						group.addTask {
							defer { signal.finish() }
							do {
								try await acceptor.withConnection { stream in
									try await TCPChannelBridge().withChannel(
										stream: stream,
										on: loops.next(),
										setup: { $0.eventLoop.makeSucceededFuture($0) },
										body: { channel in
											signal.yield(channel)
											if write {
												channel.write(ByteBuffer(repeating: 1, count: 262_144), promise: nil)
												try await channel.flushAndWaitForWrites()
											}
											try await channel.closeFuture.get()
										}
									)
								}
							} catch {
								if !Task.isCancelled { Issue.record(error) }
							}
						}
						group.addTask {
							do {
								try await node.withTCPConnection(to: endpoint) { _ in
									let (hold, finish) = AsyncStream<Void>.makeStream(
										bufferingPolicy: .bufferingNewest(1)
									)
									defer { finish.finish() }
									for await _ in hold {}
								}
							} catch {
								if !Task.isCancelled { Issue.record(error) }
							}
						}
						var notification = ready.makeAsyncIterator()
						if let channel = await notification.next() {
							let transport = channel as! StreamChannel
							do {
								while try await channel.eventLoop.submit({
									write ? transport.state.value.inFlight == nil : !transport.state.value.readInFlight
								}).get() {
									await Task.yield()
								}
							} catch {
								Issue.record(error)
							}
							group.cancelAll()
							await group.waitForAll()
							#expect(!channel.isActive)
							await #expect(throws: ChannelError.ioOnClosedChannel) {
								try await channel.writeAndFlush(ByteBuffer(bytes: [1])).get()
							}
						} else {
							Issue.record("Bridge setup ended before readiness")
							group.cancelAll()
						}
					}
					async let next: Void = acceptor.withConnection { stream throws(NodeError) in
						#expect(try await stream.receive() == [42])
						try await stream.writeAll([43])
						try await stream.finishSending()
					}
					try await node.withTCPConnection(to: endpoint) { stream throws(NodeError) in
						try await stream.writeAll([42])
						try await stream.finishSending()
						#expect(try await stream.receive() == [43])
						#expect(try await stream.receive() == nil)
					}
					try await next
				}
			}
		} catch {
			do { try await loops.shutdownGracefully() } catch { Issue.record(error) }
			throw error
		}
		try await loops.shutdownGracefully()
	}

	@Test("Setup and application errors survive joined cleanup", arguments: [false, true])
	func failure(setup: Bool) async throws(any Error) {
		try await BridgeConnectionFixture.withPair { stream, loop in
			do throws(ChannelBridgeFailure) {
				try await TCPChannelBridge().withChannel(
					stream: stream,
					on: loop,
					setup: { channel -> EventLoopFuture<any Channel> in
						if setup { return loop.makeFailedFuture(IntegrationProbeError.external("initiating failure")) }
						return loop.makeSucceededFuture(channel)
					},
					body: { _ in throw IntegrationProbeError.external("initiating failure") }
				)
				Issue.record("Initiating failure was lost")
			} catch {
				switch error {
				case .configuration(let cause):
					#expect(setup)
					#expect(cause as? IntegrationProbeError == .external("initiating failure"))
				case .application(let cause):
					#expect(!setup)
					#expect(cause as? IntegrationProbeError == .external("initiating failure"))
				default:
					Issue.record(error)
				}
			}
		} client: { stream throws(NodeError) in
			#expect(try await stream.receive() == nil)
		}
	}
}
