// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NIOCore
import NIOHTTP1
import NIOPosix
import Synchronization

/// A loopback HTTP/1.1 server for DERP map fetch tests. Each request gets the
/// response `respond` builds from its headers; requests are recorded.
final class LocalHTTPServer: Sendable {
	typealias Respond =
		@Sendable (HTTPHeaders) -> (status: HTTPResponseStatus, headers: [(String, String)], body: [UInt8])

	let channel: any Channel
	let requests: RequestLog

	var url: String { "http://127.0.0.1:\(channel.localAddress!.port!)/derpmap.json" }

	init(respond: @escaping Respond) async throws {
		let requests = RequestLog()
		self.requests = requests
		channel = try await ServerBootstrap(group: MultiThreadedEventLoopGroup.singleton)
			.serverChannelOption(.socketOption(.so_reuseaddr), value: 1)
			.childChannelInitializer { channel in
				channel.eventLoop.makeCompletedFuture {
					try channel.pipeline.syncOperations.configureHTTPServerPipeline()
					try channel.pipeline.syncOperations.addHandler(Handler(respond: respond, requests: requests))
				}
			}
			.bind(host: "127.0.0.1", port: 0)
			.get()
	}

	func close() async throws {
		try await channel.close()
	}

	final class RequestLog: Sendable {
		private let storage = Mutex<[HTTPHeaders]>([])

		var headers: [HTTPHeaders] { storage.withLock { $0 } }

		func record(_ value: HTTPHeaders) {
			storage.withLock { $0.append(value) }
		}
	}

	private final class Handler: ChannelInboundHandler, Sendable {
		typealias InboundIn = HTTPServerRequestPart
		typealias OutboundOut = HTTPServerResponsePart

		let respond: Respond
		let requests: RequestLog

		init(respond: @escaping Respond, requests: RequestLog) {
			self.respond = respond
			self.requests = requests
		}

		// The request head, kept until its end arrives.
		private let pending = Mutex<HTTPHeaders?>(nil)

		func channelRead(context: ChannelHandlerContext, data: NIOAny) {
			// Answer once the whole request is read, as a real server does; replying
			// and closing on the head races the client's remaining writes.
			switch unwrapInboundIn(data) {
			case .head(let head):
				pending.withLock { $0 = head.headers }
				return
			case .body:
				return
			case .end:
				break
			}
			guard let headers = pending.withLock({ $0 }) else { return }
			requests.record(headers)
			let response = respond(headers)
			var fields = HTTPHeaders(response.headers)
			fields.add(name: "Content-Length", value: String(response.body.count))
			fields.add(name: "Connection", value: "close")
			context.write(
				wrapOutboundOut(.head(HTTPResponseHead(version: .http1_1, status: response.status, headers: fields))),
				promise: nil
			)
			context.write(wrapOutboundOut(.body(.byteBuffer(ByteBuffer(bytes: response.body)))), promise: nil)
			let channel = context.channel
			context.writeAndFlush(wrapOutboundOut(.end(nil))).whenComplete { _ in channel.close(promise: nil) }
		}
	}
}
