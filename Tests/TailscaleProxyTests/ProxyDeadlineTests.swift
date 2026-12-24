// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NIOCore
import NIOPosix
import Tailscale
import Testing

@_spi(AdapterSupport) @testable import TailscaleProxy
@Suite("Managed proxy deterministic deadlines", .timeLimit(.minutes(1)))
struct ProxyDeadlineTests {
	@Test(
		"A phase succeeds only before its deadline, even when nothing has closed the connection yet",
		arguments: [(-1, true), (0, false), (1, false)]
	)
	func transitionDeadlines(offset: Int, succeeds: Bool) async {
		// No watchdog runs here, as when its task is delayed.
		func establishment() -> (ProxyEstablishment<NetstackManualClock>, NetstackManualClock) {
			let clock = NetstackManualClock()
			let deadline = clock.now.advanced(by: .seconds(5))
			return (ProxyEstablishment(clock: clock, handshakeDeadline: deadline), clock)
		}
		let (handshake, handshakeClock) = establishment()
		await handshakeClock.advance(by: .seconds(5) + .milliseconds(offset))
		#expect(await handshake.beginDial(timeout: .seconds(30)) == succeeds)
		#expect(await handshake.expire() == !succeeds)

		let (dial, dialClock) = establishment()
		#expect(await dial.beginDial(timeout: .seconds(30)))
		await dialClock.advance(by: .seconds(30) + .milliseconds(offset))
		#expect(await dial.complete() == succeeds)
		#expect(await dial.connected == succeeds)
		// A connected proxy has no deadline left.
		await dialClock.advance(by: .seconds(60))
		#expect(await dial.expire() == !succeeds)
	}

	@Test("A partial handshake expires only when the injected clock advances", arguments: ProxyProtocol.allCases)
	func timeout(protocolKind: ProxyProtocol) async throws(any Error) {
		let loops = MultiThreadedEventLoopGroup(numberOfThreads: 1)
		do {
			let clock = NetstackManualClock()
			let node = try TailscaleNode()
			let proxy = LocalProxy(protocol: protocolKind)
			let (ready, signal) = AsyncStream<SocketAddress>.makeStream(bufferingPolicy: .bufferingNewest(1))
			try await withThrowingTaskGroup(of: Void.self) { group in
				defer { group.cancelAll(); signal.finish() }
				group.addTask { try await proxy.run(node: node, on: loops, clock: clock) { signal.yield($0) } }
				var readiness = ready.makeAsyncIterator()
				let address = try #require(await readiness.next())
				let client = try await ProxyFixture.connect(to: address, on: loops)
				try await client.executeThenClose { input, output in
					try await output.write(ByteBuffer(bytes: [protocolKind == .socks5 ? 5 : 67]))
					#expect(await clock.waitForSleepers(1))
					await clock.advance(by: .seconds(4))
					#expect(await clock.pendingSleepCount == 1)
					await clock.advance(by: .seconds(1))
					var iterator = input.makeAsyncIterator()
					do {
						#expect(try await iterator.next() == nil)
					} catch let error as IOError {
						// Closing a timed-out socket with unread input may send RST.
						#if os(Linux)
							#expect(error.errnoCode == 104)
						#else
							#expect(error.errnoCode == 54)
						#endif
					}
				}
				await proxy.shutdown()
				try await group.waitForAll()
			}
			#expect(await clock.pendingSleepCount == 0)
		} catch {
			do {
				try await loops.shutdownGracefully()
			} catch {
				Issue.record(error)
			}
			throw error
		}
		try await loops.shutdownGracefully()
	}

	@Test(
		"A stalled tailnet dial is bounded by the dial deadline, not the handshake deadline",
		arguments: ProxyProtocol.allCases
	)
	func dialTimeout(protocolKind: ProxyProtocol) async throws(any Error) {
		let loops = MultiThreadedEventLoopGroup(numberOfThreads: 1)
		do {
			let (forwarded, packet) = AsyncStream<Void>.makeStream(bufferingPolicy: .bufferingNewest(1))
			try await BridgeNodeFixture.withNode(forwarded: packet) { node in
				let clock = NetstackManualClock()
				let proxy = LocalProxy(protocol: protocolKind)
				let (ready, signal) = AsyncStream<SocketAddress>.makeStream(bufferingPolicy: .bufferingNewest(1))
				try await withThrowingTaskGroup(of: Void.self) { group in
					defer {
						group.cancelAll()
						signal.finish()
					}
					group.addTask { try await proxy.run(node: node, on: loops, clock: clock) { signal.yield($0) } }
					var readiness = ready.makeAsyncIterator()
					let address = try #require(await readiness.next())
					let client = try await ProxyFixture.connect(to: address, on: loops)
					try await client.executeThenClose { input, output in
						// The loopback stack owns only 100.64.0.1, so this SYN is never answered.
						try await output.write(
							ProxyFixture.request(
								protocol: protocolKind,
								credentials: proxy.credentials,
								host: "100.64.0.9",
								port: 80
							)
						)
						var packets = forwarded.makeAsyncIterator()
						#expect(await packets.next() != nil)
						// The handshake deadline passes while dialing: the connection stays open.
						#expect(await clock.waitForSleepers(1))
						await clock.advance(by: .seconds(5))
						#expect(await clock.waitForSleepers(1))
						await clock.advance(by: .seconds(24))
						#expect(await clock.pendingSleepCount == 1)
						// The dial deadline (30 s after the request) closes it.
						await clock.advance(by: .seconds(1))
						var iterator = input.makeAsyncIterator()
						do {
							while let reply = try await iterator.next() {
								// SOCKS method/authentication replies precede the closure.
								#expect(protocolKind == .socks5 && reply.readableBytes <= 2)
							}
						} catch let error as IOError {
							// Closing a timed-out socket with unread input may send RST.
							#if os(Linux)
								#expect(error.errnoCode == 104)
							#else
								#expect(error.errnoCode == 54)
							#endif
						}
					}
					await proxy.shutdown()
					try await group.waitForAll()
				}
				#expect(await clock.pendingSleepCount == 0)
			}
		} catch {
			do {
				try await loops.shutdownGracefully()
			} catch {
				Issue.record(error)
			}
			throw error
		}
		try await loops.shutdownGracefully()
	}

	@Test(
		"A dial deadline shorter than the handshake deadline closes a stalled dial on time",
		arguments: ProxyProtocol.allCases
	)
	func shortDialTimeout(protocolKind: ProxyProtocol) async throws(any Error) {
		let loops = MultiThreadedEventLoopGroup(numberOfThreads: 1)
		do {
			let (forwarded, packet) = AsyncStream<Void>.makeStream(bufferingPolicy: .bufferingNewest(1))
			try await BridgeNodeFixture.withNode(forwarded: packet) { node in
				let clock = NetstackManualClock()
				let proxy = LocalProxy(protocol: protocolKind, handshakeTimeout: .seconds(5), dialTimeout: .seconds(1))
				let (ready, signal) = AsyncStream<SocketAddress>.makeStream(bufferingPolicy: .bufferingNewest(1))
				try await withThrowingTaskGroup(of: Void.self) { group in
					defer {
						group.cancelAll()
						signal.finish()
					}
					group.addTask { try await proxy.run(node: node, on: loops, clock: clock) { signal.yield($0) } }
					var readiness = ready.makeAsyncIterator()
					let address = try #require(await readiness.next())
					let client = try await ProxyFixture.connect(to: address, on: loops)
					try await client.executeThenClose { input, output in
						// The loopback stack owns only 100.64.0.1, so this SYN is never answered.
						try await output.write(
							ProxyFixture.request(
								protocol: protocolKind,
								credentials: proxy.credentials,
								host: "100.64.0.9",
								port: 80
							)
						)
						var packets = forwarded.makeAsyncIterator()
						#expect(await packets.next() != nil)
						// Dialing retired the handshake deadline: only the dial deadline sleeps.
						#expect(await clock.waitForSleepers(1))
						await clock.advance(by: .milliseconds(999))
						#expect(await clock.pendingSleepCount == 1)
						// The dial deadline (1 s after the request) closes it, well before
						// the 5 s handshake deadline.
						await clock.advance(by: .milliseconds(1))
						var iterator = input.makeAsyncIterator()
						do {
							while let reply = try await iterator.next() {
								// SOCKS method/authentication replies, then the dial failure reply.
								#expect(protocolKind == .socks5 || reply.readableBytes > 0)
							}
						} catch let error as IOError {
							// Closing a timed-out socket with unread input may send RST.
							#if os(Linux)
								#expect(error.errnoCode == 104)
							#else
								#expect(error.errnoCode == 54)
							#endif
						}
					}
					await proxy.shutdown()
					try await group.waitForAll()
				}
				#expect(await clock.pendingSleepCount == 0)
			}
		} catch {
			do {
				try await loops.shutdownGracefully()
			} catch {
				Issue.record(error)
			}
			throw error
		}
		try await loops.shutdownGracefully()
	}
}
