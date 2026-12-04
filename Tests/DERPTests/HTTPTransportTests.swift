// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import DERP
@testable import DERPNative
import NIOCore
import NIOPosix
import Testing

@Suite("DERP TLS connection lifecycle")
struct HTTPTransportTests {
	enum Stop: CaseIterable, Sendable { case deadline, cancellation }

	@Test("Deadline and cancellation close a peer that never completes TLS", arguments: Stop.allCases)
	func timeout(stop: Stop) async throws {
		let listener = try await ServerBootstrap(group: MultiThreadedEventLoopGroup.singleton)
			.bind(host: "127.0.0.1", port: 0) { channel in
				channel.eventLoop.makeCompletedFuture {
					try NIOAsyncChannel<ByteBuffer, ByteBuffer>(wrappingChannelSynchronously: channel)
				}
			}
		let address = try #require(listener.channel.localAddress)
		let clock = DERPManualClock()
		try await listener.executeThenClose { inbound in
			try await withThrowingTaskGroup(of: Void.self) { group in
				group.addTask {
					await #expect(throws: stop == .deadline ? ConnectionError.timedOut : .cancelled) {
						try await HTTPTransport.withConnection(
							to: address,
							serverName: "localhost",
							clock: clock,
							timeout: .seconds(5)
						) { _, _ throws(ConnectionError) in Issue.record("TLS unexpectedly completed") }
					}
				}
				var accepted = inbound.makeAsyncIterator()
				let peer = try #require(try await accepted.next())
				try await peer.executeThenClose { input, _ async throws in
					var bytes = input.makeAsyncIterator()
					#expect(try await bytes.next() != nil)  // ClientHello proves setup reached TLS.
					#expect(await clock.waitForSleepers(1))
					if stop == .deadline { await clock.advance(by: .seconds(5)) } else { group.cancelAll() }
					#expect(try await bytes.next() == nil)
				}
				try await group.waitForAll()
			}
		}
		#expect(await clock.pendingSleepCount == 0)
	}

	@Test("Cancellation before dialing opens no connection")
	func alreadyCancelled() async throws {
		try await withThrowingTaskGroup(of: Void.self) { group in
			group.cancelAll()
			group.addTask {
				await #expect(throws: ConnectionError.cancelled) {
					try await HTTPTransport.withConnection(
						to: SocketAddress(ipAddress: "127.0.0.1", port: 1),
						serverName: "localhost",
						clock: ContinuousClock()
					) { _, _ throws(ConnectionError) in Issue.record("Unexpected connection") }
				}
			}
			try await group.waitForAll()
		}
	}

	@Test(
		"Invalid authorities are rejected before opening a socket",
		arguments: ["", "bad\r\nHost: other", "localhost/path", "localhost:443", "local\0host"]
	)
	func invalidName(name: String) async throws {
		let address = try SocketAddress(ipAddress: "127.0.0.1", port: 1)
		await #expect(throws: ConnectionError.invalidEndpoint) {
			try await HTTPTransport.withConnection(
				to: address,
				serverName: name,
				clock: ContinuousClock()
			) {
				_,
				_ throws(ConnectionError) in Issue.record("Invalid endpoint reached body")
			}
		}
	}
}
