// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NIOCore
import NIOHTTP1
import NIOPosix
import NIOSSL
import Synchronization

/// A loopback HTTP proxy for DERP map fetch tests. With a TLS context it accepts
/// `CONNECT`, then terminates the tunnel itself with that context and answers
/// one HTTP request with `body`; without one it accepts TCP and never answers.
/// It records each `CONNECT` target and each connection's closure.
final class LocalConnectProxy: Sendable {
	let channel: any Channel
	let log: Log

	var port: Int { channel.localAddress!.port! }

	init(tls: NIOSSLContext?, body: [UInt8] = []) async throws {
		let log = Log()
		self.log = log
		channel = try await ServerBootstrap(group: MultiThreadedEventLoopGroup.singleton)
			.serverChannelOption(.socketOption(.so_reuseaddr), value: 1)
			.childChannelInitializer { channel in
				channel.eventLoop.makeCompletedFuture {
					log.recordAccepted()
					channel.closeFuture.whenComplete { _ in log.recordClosed() }
					guard let tls else { return }
					try channel.pipeline.syncOperations.addHandler(Connect(tls: tls, body: body, log: log))
				}
			}
			.bind(host: "127.0.0.1", port: 0)
			.get()
	}

	func close() async throws {
		try await channel.close()
	}

	final class Log: Sendable {
		private struct State {
			var targets: [String] = []
			var accepted = 0
			var closed = 0
		}
		private let state = Mutex(State())

		var targets: [String] { state.withLock { $0.targets } }
		var accepted: Int { state.withLock { $0.accepted } }
		var closed: Int { state.withLock { $0.closed } }

		func recordAccepted() { state.withLock { $0.accepted += 1 } }
		func recordClosed() { state.withLock { $0.closed += 1 } }
		func record(_ target: String) { state.withLock { $0.targets.append(target) } }
	}

	/// Reads the `CONNECT` head, answers 200, then serves HTTPS on the tunnel.
	private final class Connect: ChannelInboundHandler, RemovableChannelHandler {
		typealias InboundIn = ByteBuffer
		typealias OutboundOut = ByteBuffer

		private let tls: NIOSSLContext
		private let body: [UInt8]
		private let log: Log
		private var head = ""

		init(tls: NIOSSLContext, body: [UInt8], log: Log) {
			self.tls = tls
			self.body = body
			self.log = log
		}

		func channelRead(context: ChannelHandlerContext, data: NIOAny) {
			let buffer = unwrapInboundIn(data)
			head += String(decoding: buffer.readableBytesView, as: UTF8.self)
			guard head.hasSuffix("\r\n\r\n") else { return }
			let requestLine = head.split(separator: "\r\n").first.map(String.init) ?? ""
			let parts = requestLine.split(separator: " ")
			guard parts.count == 3, parts[0] == "CONNECT" else {
				context.close(promise: nil)
				return
			}
			log.record(String(parts[1]))
			let reply = context.channel.allocator.buffer(string: "HTTP/1.1 200 Connection established\r\n\r\n")
			context.writeAndFlush(wrapOutboundOut(reply), promise: nil)
			do {
				let pipeline = context.pipeline.syncOperations
				try pipeline.addHandler(NIOSSLServerHandler(context: tls))
				try pipeline.configureHTTPServerPipeline()
				try pipeline.addHandler(Respond(body: body))
				context.pipeline.syncOperations.removeHandler(context: context, promise: nil)
			} catch {
				context.close(promise: nil)
			}
		}
	}

	private final class Respond: ChannelInboundHandler {
		typealias InboundIn = HTTPServerRequestPart
		typealias OutboundOut = HTTPServerResponsePart

		private let body: [UInt8]

		init(body: [UInt8]) { self.body = body }

		func channelRead(context: ChannelHandlerContext, data: NIOAny) {
			guard case .end = unwrapInboundIn(data) else { return }
			var fields = HTTPHeaders()
			fields.add(name: "Content-Length", value: String(body.count))
			fields.add(name: "Connection", value: "close")
			context.write(
				wrapOutboundOut(.head(HTTPResponseHead(version: .http1_1, status: .ok, headers: fields))),
				promise: nil
			)
			context.write(
				wrapOutboundOut(.body(.byteBuffer(context.channel.allocator.buffer(bytes: body)))),
				promise: nil
			)
			let channel = context.channel
			context.writeAndFlush(wrapOutboundOut(.end(nil))).whenComplete { _ in channel.close(promise: nil) }
		}
	}
}
