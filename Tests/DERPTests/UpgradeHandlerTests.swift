// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Setup and cleanup shared by both DERP upgrades: the request is sent once,
// bytes that arrive with or after the response reach the socket, and a
// rejected, truncated or closed handshake fails and closes. Protocol-specific
// response rules stay in HTTPUpgradeTests and WebSocketUpgradeTests.
@testable import DERPNative
import NIOCore
import NIOEmbedded
import Testing

@testable import DERP

@Suite("DERP upgrade setup and cleanup")
struct UpgradeHandlerTests {
	static let upgrades: [DERPUpgrade] = [.derp, .webSocket]

	/// A channel with the upgrade installed before or after activation, and
	/// the request it sent.
	static func start(
		_ upgrade: DERPUpgrade,
		activeFirst: Bool = false
	) async throws -> (NIOAsyncTestingChannel, EventLoopFuture<HTTPTransport.Socket>, String) {
		let channel = NIOAsyncTestingChannel()
		let address = try SocketAddress(ipAddress: "127.0.0.1", port: 443)
		if activeFirst { try await channel.connect(to: address) }
		let upgraded = try await channel.testingEventLoop.executeInContext {
			try HTTPTransport.configureHTTP(on: channel, authority: "relay.example", upgrade: upgrade)
		}
		if !activeFirst { try await channel.connect(to: address) }
		var request = ByteBuffer()
		while var part = try await channel.readOutbound(as: ByteBuffer.self) { request.writeBuffer(&part) }
		return (channel, upgraded, String(buffer: request))
	}

	/// The protocol's accepting response to `request`.
	static func accepting(_ upgrade: DERPUpgrade, _ request: String) -> String {
		switch upgrade {
		case .derp: HTTPUpgradeTests.response
		case .webSocket: WebSocketUpgradeTests.response(request)
		}
	}

	/// DERP bytes as the server sends them: unframed, or in one binary message.
	static func payload(_ upgrade: DERPUpgrade, _ bytes: [UInt8]) -> [UInt8] {
		switch upgrade {
		case .derp: bytes
		case .webSocket: [0x82, UInt8(bytes.count)] + bytes
		}
	}

	static func finish(_ channel: NIOAsyncTestingChannel) async {
		_ = try? await channel.finish(acceptAlreadyClosed: true)
	}

	static func requestCount(_ request: String) -> Int {
		request.split(separator: "\r\n").count { $0 == "GET /derp HTTP/1.1" }
	}

	@Test("One request whether the upgrade is installed before or after activation", arguments: upgrades)
	func oneRequest(upgrade: DERPUpgrade) async throws {
		for activeFirst in [false, true] {
			let (channel, upgraded, request) = try await Self.start(upgrade, activeFirst: activeFirst)
			#expect(Self.requestCount(request) == 1)
			#expect(request.contains("Host: relay.example\r\n"))
			try await channel.writeInbound(ByteBuffer(string: Self.accepting(upgrade, request)))
			let socket = try await upgraded.get()
			try await socket.executeThenClose { _, _ async throws in }
			// Nothing further was written: no second request.
			#expect(try await channel.readOutbound(as: ByteBuffer.self) == nil)
			await Self.finish(channel)
		}
	}

	@Test("Every split of the response keeps the DERP bytes that follow it", arguments: upgrades)
	func everySplit(upgrade: DERPUpgrade) async throws {
		let greeting: [UInt8] = [1, 0, 0, 0, 40, 68, 69, 82, 80]
		let probe = try await Self.start(upgrade)
		let length = Self.accepting(upgrade, probe.2).utf8.count
		await Self.finish(probe.0)
		for offset in 0...length {
			let (channel, upgraded, request) = try await Self.start(upgrade)
			let response = Array(Self.accepting(upgrade, request).utf8)
			try await channel.writeInbound(ByteBuffer(bytes: response.prefix(offset)))
			try await channel.writeInbound(
				ByteBuffer(bytes: Array(response.dropFirst(offset)) + Self.payload(upgrade, greeting))
			)
			let socket = try await upgraded.get()
			try await socket.executeThenClose { inbound, _ async throws in
				var iterator = inbound.makeAsyncIterator()
				var received: [UInt8] = []
				while received.count < greeting.count {
					received += try #require(try await iterator.next()).readableBytesView
				}
				#expect(received == greeting, "split at \(offset)")
			}
			await Self.finish(channel)
		}
	}

	@Test("EOF during the deferred upgrade keeps the final DERP bytes, then ends", arguments: upgrades)
	func eofDuringUpgrade(upgrade: DERPUpgrade) async throws {
		let (channel, upgraded, request) = try await Self.start(upgrade)
		try await channel.testingEventLoop.executeInContext {
			var response = ByteBuffer(string: Self.accepting(upgrade, request))
			response.writeBytes(Self.payload(upgrade, [1, 2, 3]))
			channel.pipeline.syncOperations.fireChannelRead(NIOAny(response))
			channel.close(promise: nil)
		}
		let socket = try await upgraded.get()
		try await socket.executeThenClose { inbound, _ async throws in
			var iterator = inbound.makeAsyncIterator()
			#expect(try await iterator.next() == ByteBuffer(bytes: [1, 2, 3]))
			#expect(try await iterator.next() == nil)
		}
		await Self.finish(channel)
	}

	@Test("A rejected status fails at once without collecting its body and closes", arguments: upgrades)
	func rejectedStatus(upgrade: DERPUpgrade) async throws {
		let (channel, upgraded, _) = try await Self.start(upgrade)
		try await channel.writeInbound(ByteBuffer(string: "HTTP/1.1 403 Forbidden\r\nContent-Length: 99999999\r\n\r\n"))
		await #expect(throws: ConnectionError.httpStatus(403)) { try await upgraded.get() }
		#expect(!channel.isActive)
		await Self.finish(channel)
	}

	@Test("A closed, truncated or malformed handshake fails and closes", arguments: upgrades)
	func incomplete(upgrade: DERPUpgrade) async throws {
		for response in ["", "HTTP/1.1 101 Switching Protocols\r\n", "garbage\r\n\r\n"] {
			let (channel, upgraded, _) = try await Self.start(upgrade)
			if !response.isEmpty { _ = try? await channel.writeInbound(ByteBuffer(string: response)) }
			if channel.isActive { try await channel.close() }
			await #expect(throws: ConnectionError.self) { try await upgraded.get() }
			#expect(!channel.isActive)
			await Self.finish(channel)
		}
	}

	@Test("Installing on a closed or closing channel fails and settles the upgrade promise", arguments: [false, true])
	func installAfterClose(closing: Bool) async throws {
		let channel = NIOAsyncTestingChannel()
		try await channel.connect(to: SocketAddress(ipAddress: "127.0.0.1", port: 443))
		if !closing {
			try await channel.close()
			await channel.testingEventLoop.run()
		}
		await #expect(throws: ConnectionError.self) {
			// While closing, the channel is inactive but keeps its handlers for one turn.
			let upgraded = try await channel.testingEventLoop.executeInContext {
				if closing { channel.close(promise: nil) }
				return try HTTPTransport.configureHTTP(on: channel, authority: "relay.example", upgrade: .derp)
			}
			await channel.testingEventLoop.run()
			_ = try await upgraded.get()
		}
		_ = try? await channel.finish(acceptAlreadyClosed: true)
	}
}
