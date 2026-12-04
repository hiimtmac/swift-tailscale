// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// DERP over WebSocket (tailscale.com 6a92f86aceb2 feature/derpwebsocket,
// coder/websocket v1.8.15 client checks, derpserver's "derp" subprotocol and
// wsconn binary messages). RFC 6455 section 1.3's accept example.
@testable import DERPNative
import NIOCore
import NIOEmbedded
import Testing

@Suite("DERP WebSocket upgrade")
struct WebSocketUpgradeTests {
	static func start() async throws -> (NIOAsyncTestingChannel, EventLoopFuture<HTTPTransport.Socket>, String) {
		let channel = NIOAsyncTestingChannel()
		let upgraded = try await channel.testingEventLoop.executeInContext {
			try HTTPTransport.configureHTTP(on: channel, authority: "derp.example.com", upgrade: .webSocket)
		}
		try await channel.connect(to: SocketAddress(ipAddress: "127.0.0.1", port: 443))
		var request = ByteBuffer()
		while var part = try await channel.readOutbound(as: ByteBuffer.self) { request.writeBuffer(&part) }
		return (channel, upgraded, request.readString(length: request.readableBytes)!)
	}

	/// Testing channels keep their pipeline alive until finished (ASan leak check).
	static func finish(_ channel: NIOAsyncTestingChannel) async {
		_ = try? await channel.finish(acceptAlreadyClosed: true)
	}

	static func key(_ request: String) -> String {
		let line = request.split(separator: "\r\n").first { $0.hasPrefix("Sec-WebSocket-Key: ") }!
		return String(line.dropFirst("Sec-WebSocket-Key: ".count))
	}

	static func response(
		_ request: String,
		accept: String? = nil,
		upgrade: String = "websocket",
		subprotocol: String = "derp",
		extra: String = ""
	) -> String {
		let value = accept ?? WebSocketUpgrade.acceptValue(forKey: key(request))
		return "HTTP/1.1 101 Switching Protocols\r\nUpgrade: \(upgrade)\r\nConnection: Upgrade\r\n"
			+ "Sec-WebSocket-Accept: \(value)\r\nSec-WebSocket-Protocol: \(subprotocol)\r\n\(extra)\r\n"
	}

	/// The client's frames: (opcode, unmasked payload), each required masked.
	static func frames(_ channel: NIOAsyncTestingChannel) async throws -> [(UInt8, [UInt8])] {
		var bytes: [UInt8] = []
		while let part = try await channel.readOutbound(as: ByteBuffer.self) { bytes += part.readableBytesView }
		var frames: [(UInt8, [UInt8])] = []
		var index = 0
		while index < bytes.count {
			let opcode = bytes[index] & 0x0f
			#expect(bytes[index] & 0x80 != 0, "FIN")
			#expect(bytes[index + 1] & 0x80 != 0, "client frames are masked")
			var length = Int(bytes[index + 1] & 0x7f)
			index += 2
			if length == 126 {
				length = Int(bytes[index]) << 8 | Int(bytes[index + 1])
				index += 2
			}
			let mask = Array(bytes[index..<(index + 4)])
			index += 4
			frames.append((opcode, (0..<length).map { bytes[index + $0] ^ mask[$0 % 4] }))
			index += length
		}
		return frames
	}

	@Test("RFC 6455 section 1.3: the accept value for the sample key")
	func acceptValue() {
		#expect(WebSocketUpgrade.acceptValue(forKey: "dGhlIHNhbXBsZSBub25jZQ==") == "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
	}

	@Test("GET /derp asks for a WebSocket with the derp subprotocol and a fresh 16-byte key")
	func request() async throws {
		let (channel, upgraded, request) = try await Self.start()
		#expect(request.hasPrefix("GET /derp HTTP/1.1\r\n"))
		for header in [
			"Host: derp.example.com", "Upgrade: websocket", "Connection: Upgrade", "Sec-WebSocket-Version: 13",
			"Sec-WebSocket-Protocol: derp",
		] {
			#expect(request.contains(header + "\r\n"), "\(header)")
		}
		#expect(Self.key(request).count == 24 && Self.key(request).hasSuffix("=="))
		let (secondChannel, _, second) = try await Self.start()
		#expect(Self.key(second) != Self.key(request))
		try await channel.close()
		await #expect(throws: ConnectionError.unexpectedEOF) { try await upgraded.get() }
		await Self.finish(channel)
		await Self.finish(secondChannel)
	}

	@Test("DERP bytes travel in binary messages both ways; pings are answered")
	func exchange() async throws {
		let (channel, upgraded, request) = try await Self.start()
		var reply = ByteBuffer(string: Self.response(request))
		// A server binary frame in the same read as the response, then a split one.
		reply.writeBytes([0x82, 5, 1, 0, 0, 0, 40])
		reply.writeBytes([0x02, 2, 68, 69])
		try await channel.writeInbound(reply)
		try await channel.writeInbound(ByteBuffer(bytes: [0x80, 2, 82, 80]))
		let socket = try await upgraded.get()
		try await socket.executeThenClose { inbound, outbound async throws in
			var iterator = inbound.makeAsyncIterator()
			var received: [UInt8] = []
			while received.count < 9 {
				received += try #require(try await iterator.next()).readableBytesView
			}
			#expect(received == [1, 0, 0, 0, 40, 68, 69, 82, 80])
			try await outbound.write(ByteBuffer(bytes: [2, 0, 0, 0, 0]))
			try await outbound.write(ByteBuffer(bytes: [UInt8](repeating: 7, count: 40000)))
			try await channel.writeInbound(ByteBuffer(bytes: [0x89, 3, 1, 2, 3]))
			let frames = try await Self.frames(channel)
			#expect(frames.map(\.0) == [2, 2, 2, 2, 10])
			#expect(frames[0].1 == [2, 0, 0, 0, 0])
			// Messages stay below the derper's 32,768-byte read limit.
			#expect(frames[1...3].map(\.1.count) == [16384, 16384, 7232])
			#expect(frames[4].1 == [1, 2, 3])
		}
		await Self.finish(channel)
	}

	@Test(
		"coder/websocket's response checks fail the upgrade",
		arguments: [
			("accept", ConnectionError.io("WebSocket upgrade response is invalid")),
			("upgrade", ConnectionError.io("WebSocket upgrade response is invalid")),
			("protocol", ConnectionError.io("WebSocket subprotocol chat was not offered")),
			("extension", ConnectionError.io("WebSocket extensions were not offered")),
			("status", ConnectionError.httpStatus(403)),
		] as [(String, ConnectionError)]
	)
	func rejected(kind: String, error: ConnectionError) async throws {
		let (channel, upgraded, request) = try await Self.start()
		let response: String
		switch kind {
		case "accept": response = Self.response(request, accept: "s3pPLMBiTxaQ9kZytfuyZmdd/+I=")
		case "upgrade": response = Self.response(request, upgrade: "DERP")
		case "protocol": response = Self.response(request, subprotocol: "chat")
		case "extension": response = Self.response(request, extra: "Sec-WebSocket-Extensions: permessage-deflate\r\n")
		default: response = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"
		}
		try await channel.writeInbound(ByteBuffer(string: response))
		await #expect(throws: error) { try await upgraded.get() }
		#expect(!channel.isActive)
		await Self.finish(channel)
	}

	@Test("A text message or close frame ends the connection with a close frame")
	func closing() async throws {
		for opcode: UInt8 in [0x81, 0x88] {
			let (channel, upgraded, request) = try await Self.start()
			try await channel.writeInbound(ByteBuffer(string: Self.response(request)))
			let socket = try await upgraded.get()
			try await socket.executeThenClose { _, _ async throws in
				try await channel.writeInbound(ByteBuffer(bytes: [opcode, 0]))
				let frames = try await Self.frames(channel)
				#expect(frames.map(\.0) == [8])
			}
			await Self.finish(channel)
		}
	}
}
