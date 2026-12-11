// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

@testable import ControlNative
import NIOCore
import NIOPosix
import NIOSSL
import Testing

@testable import Control

@Suite("Control socket initialization", .timeLimit(.minutes(1)))
struct ControlSocketLifecycleTests {
	@Test(
		"Upgrade requests start on connected explicit and DNS channels",
		arguments: [false, true]
	)
	func activation(dns: Bool) async throws {
		let listener = try await ServerBootstrap(group: MultiThreadedEventLoopGroup.singleton)
			.bind(host: "127.0.0.1", port: 0) { channel in
				channel.eventLoop.makeCompletedFuture {
					try NIOAsyncChannel<ByteBuffer, ByteBuffer>(wrappingChannelSynchronously: channel)
				}
			}
		let address = try #require(listener.channel.localAddress)
		let port = try #require(address.port)
		let endpoint = try ControlEndpoint("http://localhost:\(port)/")
		try await listener.executeThenClose { inbound in
			try await withThrowingTaskGroup(of: Void.self) { group in
				defer { group.cancelAll() }
				group.addTask {
					let attempt = ControlConnectionAttempt()
					try await withTaskCancellationHandler {
						let upgraded = try await ControlSocket.connect(
							endpoint: endpoint,
							address: dns ? nil : address,
							trustRoots: .default,
							attempt: attempt,
							clock: ControlManualClock()
						) { channel, _ in
							try ControlHTTPUpgrade.install(
								on: channel,
								authority: endpoint.authority,
								initiation: "test"
							)
						}
						// The server closes after observing the actual request.
						await #expect(throws: RegistrationError.transport) { try await upgraded.get() }
					} onCancel: {
						attempt.cancel()
					}
				}
				var peers = inbound.makeAsyncIterator()
				let peer = try #require(try await peers.next())
				try await peer.executeThenClose { input, _ in
					var request = ""
					for try await bytes in input {
						request += String(decoding: bytes.readableBytesView, as: UTF8.self)
						if request.contains("\r\n\r\n") { break }
					}
					#expect(request.hasPrefix("POST /ts2021 HTTP/1.1\r\n"))
					#expect(request.contains("X-Tailscale-Handshake: test\r\n"))
				}
				try await group.waitForAll()
			}
		}
	}
}
