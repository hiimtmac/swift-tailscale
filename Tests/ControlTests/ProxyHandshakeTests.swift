// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// HTTP CONNECT as tailscale.com 6a92f86aceb2 derphttp dialNodeUsingProxy writes
// it; SOCKS5 as golang.org/x/net v0.62.0 internal/socks (Dialer.connect and
// UsernamePassword.Authenticate) speaks it.
import NIOCore
import NIOEmbedded
import Testing

@testable import ControlNative

@Suite("Proxy tunnel handshakes")
struct ProxyHandshakeTests {
	static func start(_ kind: ProxyHandshake.Kind) async throws -> (NIOAsyncTestingChannel, EventLoopFuture<Void>) {
		let channel = NIOAsyncTestingChannel()
		try await channel.connect(to: SocketAddress(ipAddress: "127.0.0.1", port: 3128))
		let opened = try await channel.testingEventLoop.executeInContext {
			try ProxyHandshake.install(on: channel, kind)
		}
		return (channel, opened)
	}

	/// Testing channels keep their pipeline alive until finished (ASan leak check).
	static func finish(_ channel: NIOAsyncTestingChannel) async {
		_ = try? await channel.finish(acceptAlreadyClosed: true)
	}

	static func written(_ channel: NIOAsyncTestingChannel) async throws -> [UInt8] {
		var bytes: [UInt8] = []
		while let part = try await channel.readOutbound(as: ByteBuffer.self) { bytes += part.readableBytesView }
		return bytes
	}

	static func removed(_ channel: NIOAsyncTestingChannel) async throws -> Bool {
		try await channel.testingEventLoop.executeInContext {
			(try? channel.pipeline.syncOperations.handler(type: ProxyHandshake.self)) == nil
		}
	}

	@Test("CONNECT writes Go's request; a split 200 response opens the tunnel and removes the handler")
	func connect() async throws {
		let (channel, opened) = try await Self.start(
			.connect(target: "derp.example.com:443", authorization: "Basic YTpi")
		)
		let request = try await String(decoding: Self.written(channel), as: UTF8.self)
		#expect(
			request
				== "CONNECT derp.example.com:443 HTTP/1.1\r\nHost: derp.example.com:443\r\nProxy-Authorization: Basic YTpi\r\n\r\n"
		)
		try await channel.writeInbound(ByteBuffer(string: "HTTP/1.1 200 Connection est"))
		try await channel.writeInbound(ByteBuffer(string: "ablished\r\nVia: proxy\r\n\r\n"))
		try await opened.get()
		#expect(try await Self.removed(channel))
		// Later bytes belong to the tunnel and pass through.
		try await channel.writeInbound(ByteBuffer(bytes: [22, 3, 1]))
		#expect(try await channel.readInbound(as: ByteBuffer.self) == ByteBuffer(bytes: [22, 3, 1]))
		await Self.finish(channel)
	}

	@Test(
		"CONNECT failures: other statuses, malformed lines, early tunnel bytes and EOF",
		arguments: [
			("HTTP/1.1 407 Proxy Authentication Required\r\n\r\n", ProxyError.connectStatus(407)),
			("HTTP/1.0 403 Forbidden\r\nContent-Length: 0\r\n\r\n", ProxyError.connectStatus(403)),
			("SSH-2.0-OpenSSH\r\n\r\n", ProxyError.malformedResponse),
			("HTTP/1.1 200 OK\r\n\r\nextra", ProxyError.malformedResponse),
			("HTTP/1.1 200 OK\r\n", ProxyError.unexpectedEOF),
		] as [(String, ProxyError)]
	)
	func connectFailures(response: String, error: ProxyError) async throws {
		let (channel, opened) = try await Self.start(.connect(target: "derp.example.com:8443", authorization: nil))
		let request = try await String(decoding: Self.written(channel), as: UTF8.self)
		#expect(!request.contains("Proxy-Authorization"))
		try await channel.writeInbound(ByteBuffer(string: response))
		if error == .unexpectedEOF { try await channel.close() }
		await #expect(throws: error) { try await opened.get() }
		await Self.finish(channel)
	}

	@Test(
		"SOCKS5 without credentials: IPv4, IPv6 and names, whatever the bound address",
		arguments: [
			("192.0.2.7", [UInt8]([1, 192, 0, 2, 7])),
			("2001:db8::1", [4, 0x20, 0x01, 0x0d, 0xb8] + [UInt8](repeating: 0, count: 11) + [1]),
			("derp.example.com", [3, 16] + Array("derp.example.com".utf8)),
		] as [(String, [UInt8])]
	)
	func socks(host: String, address: [UInt8]) async throws {
		let (channel, opened) = try await Self.start(.socks5(host: host, port: 443, username: nil, password: nil))
		#expect(try await Self.written(channel) == [5, 1, 0])
		try await channel.writeInbound(ByteBuffer(bytes: [5, 0]))
		#expect(try await Self.written(channel) == [5, 1, 0] + address + [1, 187])
		// A name-form bound address, split across reads.
		try await channel.writeInbound(ByteBuffer(bytes: [5, 0, 0, 3, 4, 104]))
		try await channel.writeInbound(ByteBuffer(bytes: [111, 115, 116, 0, 80]))
		try await opened.get()
		#expect(try await Self.removed(channel))
		await Self.finish(channel)
	}

	@Test("SOCKS5 username/password (RFC 1929) when the proxy asks for it, or none if it does not")
	func socksAuthentication() async throws {
		let (channel, opened) = try await Self.start(
			.socks5(host: "192.0.2.7", port: 443, username: "alice", password: "pw")
		)
		#expect(try await Self.written(channel) == [5, 2, 0, 2])
		try await channel.writeInbound(ByteBuffer(bytes: [5, 2]))
		#expect(try await Self.written(channel) == [1, 5] + Array("alice".utf8) + [2] + Array("pw".utf8))
		try await channel.writeInbound(ByteBuffer(bytes: [1, 0]))
		#expect(try await Self.written(channel) == [5, 1, 0, 1, 192, 0, 2, 7, 1, 187])
		try await channel.writeInbound(ByteBuffer(bytes: [5, 0, 0, 1, 0, 0, 0, 0, 0, 0]))
		try await opened.get()

		let (unauthenticated, skipped) = try await Self.start(.socks5(host: "h", port: 1, username: "u", password: nil))
		_ = try await Self.written(unauthenticated)
		try await unauthenticated.writeInbound(ByteBuffer(bytes: [5, 0]))
		#expect(try await Self.written(unauthenticated) == [5, 1, 0, 3, 1, 104, 0, 1])
		try await unauthenticated.writeInbound(ByteBuffer(bytes: [5, 0, 0, 1, 0, 0, 0, 0, 0, 0]))
		try await skipped.get()
		await Self.finish(channel)
		await Self.finish(unauthenticated)
	}

	@Test(
		"SOCKS5 failures: a refused method, rejected credentials and an error reply",
		arguments: [
			([[UInt8]([5, 0xff])], ProxyError.socksAuthentication),
			([[5, 2], [1, 1]], ProxyError.socksAuthentication),
			([[5, 2], [1, 0], [5, 5, 0, 1, 0, 0, 0, 0, 0, 0]], ProxyError.socksReply(5)),
			([[4, 0]], ProxyError.malformedResponse),
			([[5, 2], [1, 0], [5, 0, 1, 1, 0, 0, 0, 0, 0, 0]], ProxyError.malformedResponse),
		] as [([[UInt8]], ProxyError)]
	)
	func socksFailures(replies: [[UInt8]], error: ProxyError) async throws {
		let (channel, opened) = try await Self.start(.socks5(host: "h", port: 1, username: "u", password: "p"))
		for reply in replies { try await channel.writeInbound(ByteBuffer(bytes: reply)) }
		await #expect(throws: error) { try await opened.get() }
		#expect(!channel.isActive)
		await Self.finish(channel)
	}

	@Test("Installing on a closed channel fails and settles the tunnel promise")
	func installAfterClose() async throws {
		let channel = NIOAsyncTestingChannel()
		try await channel.connect(to: SocketAddress(ipAddress: "127.0.0.1", port: 3128))
		try await channel.close()
		await channel.testingEventLoop.run()
		await #expect(throws: (any Error).self) {
			_ = try await channel.testingEventLoop.executeInContext {
				try ProxyHandshake.install(on: channel, .connect(target: "h:443", authorization: nil))
			}
		}
		await Self.finish(channel)
	}

	@Test("Installing while a channel is closing fails the tunnel once the handler is removed")
	func installWhileClosing() async throws {
		let channel = NIOAsyncTestingChannel()
		try await channel.connect(to: SocketAddress(ipAddress: "127.0.0.1", port: 3128))
		// The channel is inactive here, but its handlers are removed one turn later.
		let opened = try await channel.testingEventLoop.executeInContext {
			channel.close(promise: nil)
			return try ProxyHandshake.install(on: channel, .connect(target: "h:443", authorization: nil))
		}
		await channel.testingEventLoop.run()
		await #expect(throws: ProxyError.unexpectedEOF) { try await opened.get() }
		await Self.finish(channel)
	}
}
