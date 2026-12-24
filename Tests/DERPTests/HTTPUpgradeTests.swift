// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

@testable import DERPNative
import NIOCore
import NIOEmbedded
import Testing

// New behavior tests: pinned ts_derp/ts_http_util have no matching upstream tests.
// Go derphttp accepts status 101; HTTP headers must not consume coalesced DERP bytes.
@testable import DERP

@Suite("DERP HTTP upgrade")
struct HTTPUpgradeTests {
	static let response =
		"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: DERP\r\n\r\n"

	static func start() async throws -> (
		NIOAsyncTestingChannel, EventLoopFuture<HTTPTransport.Socket>
	) {
		let channel = NIOAsyncTestingChannel()
		let upgraded = try await channel.testingEventLoop.executeInContext {
			try HTTPUpgrade.install(on: channel, authority: "localhost:8443")
		}
		try await channel.connect(to: SocketAddress(ipAddress: "127.0.0.1", port: 8443))
		return (channel, upgraded)
	}

	@Test("GET /derp requests HTTP/1.1 upgrade with the intended authority")
	func request() async throws {
		let (channel, upgraded) = try await Self.start()
		var request = ByteBuffer()
		while var part = try await channel.readOutbound(as: ByteBuffer.self) {
			request.writeBuffer(&part)
		}
		let text = request.readString(length: request.readableBytes)!
		#expect(text.hasPrefix("GET /derp HTTP/1.1\r\n"))
		#expect(text.contains("Host: localhost:8443\r\n"))
		#expect(text.contains("Upgrade: DERP\r\n"))
		#expect(text.contains("Connection: Upgrade\r\n"))
		try await channel.close()
		await #expect(throws: ConnectionError.unexpectedEOF) { try await upgraded.get() }
	}

	@Test(
		"Every split preserves bytes following the HTTP response",
		arguments: 0...Self.response.utf8.count
	)
	func split(at offset: Int) async throws {
		let (channel, upgraded) = try await Self.start()
		let bytes = Array(Self.response.utf8)
		try await channel.writeInbound(ByteBuffer(bytes: bytes.prefix(offset)))
		var rest = ByteBuffer(bytes: bytes.dropFirst(offset))
		rest.writeBytes([1, 0, 0, 0, 40, 68, 69, 82, 80])
		try await channel.writeInbound(rest)
		let socket = try await upgraded.get()
		try await socket.executeThenClose { inbound, outbound async throws in
			var iterator = inbound.makeAsyncIterator()
			let greeting = try #require(try await iterator.next())
			#expect(Array(greeting.readableBytesView) == [1, 0, 0, 0, 40, 68, 69, 82, 80])
			try await outbound.write(ByteBuffer(bytes: [2, 0, 0, 0, 0]))
		}
		#expect(!channel.isActive)
	}

	@Test("A small DERP read does not retain the full TLS buffer across the async handoff")
	func compactRead() async throws {
		let (channel, upgraded) = try await Self.start()
		try await channel.writeInbound(ByteBuffer(string: Self.response))
		let socket = try await upgraded.get()
		try await socket.executeThenClose { inbound, _ async throws in
			var iterator = inbound.makeAsyncIterator()
			var source = ByteBufferAllocator().buffer(capacity: 65536)
			source.writeBytes([0xff, 1, 2, 3])
			source.moveReaderIndex(forwardBy: 1)
			try await channel.writeInbound(source)
			let first = try #require(try await iterator.next())
			#expect(first.storageCapacity < source.storageCapacity)
			source.clear()
			source.writeBytes([4, 5])
			try await channel.writeInbound(source)
			let second = try #require(try await iterator.next())
			#expect(Array(first.readableBytesView) == [1, 2, 3])
			#expect(Array(second.readableBytesView) == [4, 5])
		}
	}

	@Test(
		"Go policy accepts status 101 without validating upgrade header values",
		arguments: [
			"HTTP/1.1 101 Switching Protocols\r\n\r\n",
			"HTTP/1.1 101 Switching Protocols\r\nUpgrade: other\r\nConnection: upgrade\r\n\r\n",
		]
	)
	func statusOnly(response: String) async throws {
		let (channel, upgraded) = try await Self.start()
		var bytes = ByteBuffer(string: response)
		bytes.writeBytes([0xff, 0, 1])
		try await channel.writeInbound(bytes)
		let socket = try await upgraded.get()
		try await socket.executeThenClose { inbound, _ async throws in
			var iterator = inbound.makeAsyncIterator()
			#expect(try await iterator.next() == ByteBuffer(bytes: [0xff, 0, 1]))
		}
	}

	@Test(
		"Non-101 responses fail immediately without collecting their body",
		arguments: [100, 103, 200, 301, 403, 500]
	)
	func rejected(status: Int) async throws {
		let (channel, upgraded) = try await Self.start()
		try await channel.writeInbound(
			ByteBuffer(string: "HTTP/1.1 \(status) Failed\r\nContent-Length: 99999999\r\n\r\n")
		)
		await #expect(throws: ConnectionError.httpStatus(status)) { try await upgraded.get() }
		#expect(!channel.isActive)
	}

	@Test("Malformed, truncated and oversized HTTP responses close the connection", arguments: 0..<3)
	func invalid(kind: Int) async throws {
		let response: String
		switch kind {
		case 0: response = "garbage\r\n\r\n"
		case 1: response = "HTTP/1.1 101 Switching Protocols\r\n"
		default:
			response =
				"HTTP/1.1 101 Switching Protocols\r\nX-Huge: " + String(repeating: "x", count: 90000)
				+ "\r\n\r\n"
		}
		let (channel, upgraded) = try await Self.start()
		try await channel.writeInbound(ByteBuffer(string: response))
		if channel.isActive { try await channel.close() }
		await #expect(throws: (any Error).self) { try await upgraded.get() }
		#expect(!channel.isActive)
	}

	@Test("EOF during deferred upgrade preserves the final DERP bytes")
	func immediateEOF() async throws {
		let (channel, upgraded) = try await Self.start()
		try await channel.testingEventLoop.executeInContext {
			var response = ByteBuffer(string: "HTTP/1.1 101 Switching Protocols\r\n\r\n")
			response.writeBytes([1, 2, 3])
			channel.pipeline.syncOperations.fireChannelRead(NIOAny(response))
			channel.close(promise: nil)
		}
		let socket = try await upgraded.get()
		try await socket.executeThenClose { input, _ async throws in
			var iterator = input.makeAsyncIterator()
			#expect(try await iterator.next() == ByteBuffer(bytes: [1, 2, 3]))
			#expect(try await iterator.next() == nil)
		}
	}
}

extension HTTPUpgradeTests {
	@Test("Upgrade installation after verified TLS sends exactly one request on an active channel")
	func alreadyActive() async throws {
		let channel = NIOAsyncTestingChannel()
		try await channel.connect(to: SocketAddress(ipAddress: "127.0.0.1", port: 443))
		let upgraded = try await channel.testingEventLoop.executeInContext {
			try HTTPUpgrade.install(on: channel, authority: "relay.example")
		}
		var request = ByteBuffer()
		while var part = try await channel.readOutbound(as: ByteBuffer.self) {
			request.writeBuffer(&part)
		}
		#expect(String(buffer: request).hasPrefix("GET /derp HTTP/1.1\r\n"))
		try await channel.writeInbound(ByteBuffer(string: Self.response))
		let socket = try await upgraded.get()
		try await socket.executeThenClose { _, _ async throws in }
	}
}
