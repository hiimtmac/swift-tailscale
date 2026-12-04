// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NIOCore
import NIOEmbedded
import NIOSSL
import Testing

enum TLSHandshakeProbe {
	/// Drive actual TLS records between two in-memory transports. The encrypted
	/// application-byte round trip proves verification and handshake completion.
	static func peerCertificate(
		server context: NIOSSLContext,
		root: NIOSSLCertificate,
		hostname: String = "node.ts.net",
		protocolName: String = "http/1.1"
	) throws(any Error) -> NIOSSLCertificate {
		var config = TLSConfiguration.makeClientConfiguration()
		config.trustRoots = .certificates([root])
		config.applicationProtocols = [protocolName]
		config.shutdownTimeout = .nanoseconds(0)
		let handler = try NIOSSLClientHandler(context: NIOSSLContext(configuration: config), serverHostname: hostname)
		let client = EmbeddedChannel(handler: handler)
		let server = EmbeddedChannel(handler: NIOSSLServerHandler(context: context))
		defer {
			do {
				client.close(promise: nil)
				server.close(promise: nil)
				try exchange(client: client, server: server)
				client.embeddedEventLoop.advanceTime(by: .seconds(10))
				server.embeddedEventLoop.advanceTime(by: .seconds(10))
				_ = try client.finish(acceptAlreadyClosed: true)
				_ = try server.finish(acceptAlreadyClosed: true)
			} catch {
				Issue.record(error)
			}
		}
		let address = try SocketAddress(ipAddress: "127.0.0.1", port: 443)
		try server.connect(to: address).wait()
		try client.connect(to: address).wait()
		client.writeAndFlush(ByteBuffer(string: "verified TLS"), promise: nil)
		try exchange(client: client, server: server)
		#expect(try server.readInbound(as: ByteBuffer.self) == ByteBuffer(string: "verified TLS"))
		return try #require(handler.peerCertificate)
	}

	/// Whether a client limited to `maximum` completes a handshake.
	static func completes(
		server context: NIOSSLContext,
		root: NIOSSLCertificate,
		maximum: TLSVersion,
		hostname: String = "node.ts.net"
	) throws(any Error) -> Bool {
		var config = TLSConfiguration.makeClientConfiguration()
		config.trustRoots = .certificates([root])
		config.maximumTLSVersion = maximum
		config.minimumTLSVersion = .tlsv1
		config.applicationProtocols = ["http/1.1"]
		config.shutdownTimeout = .nanoseconds(0)
		let client = try EmbeddedChannel(
			handler: NIOSSLClientHandler(context: NIOSSLContext(configuration: config), serverHostname: hostname)
		)
		let server = EmbeddedChannel(handler: NIOSSLServerHandler(context: context))
		defer {
			// NIOSSL's close waits for its shutdown timer, which embedded loops
			// only fire when time advances, as in peerCertificate above.
			client.close(promise: nil)
			server.close(promise: nil)
			try? exchange(client: client, server: server)
			client.embeddedEventLoop.advanceTime(by: .seconds(10))
			server.embeddedEventLoop.advanceTime(by: .seconds(10))
			_ = try? client.finish(acceptAlreadyClosed: true)
			_ = try? server.finish(acceptAlreadyClosed: true)
		}
		let address = try SocketAddress(ipAddress: "127.0.0.1", port: 443)
		try server.connect(to: address).wait()
		try client.connect(to: address).wait()
		client.writeAndFlush(ByteBuffer(string: "probe"), promise: nil)
		do { try exchange(client: client, server: server) } catch { return false }
		return (try? server.readInbound(as: ByteBuffer.self)) == ByteBuffer(string: "probe")
	}

	private static func exchange(
		client: EmbeddedChannel,
		server: EmbeddedChannel
	) throws(any Error) {
		for _ in 0..<64 {
			var moved = false
			while let record = try client.readOutbound(as: IOData.self) {
				guard case .byteBuffer(let bytes) = record else { throw ChannelError.operationUnsupported }
				try server.writeInbound(bytes)
				moved = true
			}
			while let record = try server.readOutbound(as: IOData.self) {
				guard case .byteBuffer(let bytes) = record else { throw ChannelError.operationUnsupported }
				try client.writeInbound(bytes)
				moved = true
			}
			client.embeddedEventLoop.run()
			server.embeddedEventLoop.run()
			if !moved { break }
		}
	}
}
