// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import DERP

import NIOCore
import NIOHTTP1

/// Event-loop-confined adapter. NIO parses HTTP; this handler only decides when
/// the pipeline changes protocols. Application code receives an async byte stream.
final class HTTPUpgrade: ChannelInboundHandler, RemovableChannelHandler {
	typealias InboundIn = HTTPClientResponsePart
	typealias OutboundOut = HTTPClientRequestPart

	private let authority: String
	private let responseDecoder: UpgradeResponseDecoder
	private let encoder: HTTPRequestEncoder
	private let decoder: ByteToMessageHandler<UpgradeResponseDecoder>
	private let result: EventLoopPromise<HTTPTransport.Socket>
	private var completed = false
	private var requested = false

	private init(
		authority: String,
		encoder: HTTPRequestEncoder,
		responseDecoder: UpgradeResponseDecoder,
		decoder: ByteToMessageHandler<UpgradeResponseDecoder>,
		result: EventLoopPromise<HTTPTransport.Socket>
	) {
		self.authority = authority
		self.encoder = encoder
		self.responseDecoder = responseDecoder
		self.decoder = decoder
		self.result = result
	}

	/// Must run on the channel's event loop before activation.
	static func install(
		on channel: any Channel,
		authority: String
	) throws(ConnectionError) -> EventLoopFuture<HTTPTransport.Socket> {
		let result = channel.eventLoop.makePromise(of: HTTPTransport.Socket.self)
		let encoder = HTTPRequestEncoder()
		let responseDecoder = UpgradeResponseDecoder()
		let decoder = ByteToMessageHandler(responseDecoder)
		let handler = HTTPUpgrade(
			authority: authority,
			encoder: encoder,
			responseDecoder: responseDecoder,
			decoder: decoder,
			result: result
		)
		do { try channel.pipeline.syncOperations.addHandlers(encoder, decoder, handler) } catch {
			result.fail(ConnectionError.io(String(describing: error)))
			throw .io(String(describing: error))
		}
		return result.futureResult
	}

	func handlerAdded(context: ChannelHandlerContext) {
		if context.channel.isActive { request(context: context) }
	}

	func channelActive(context: ChannelHandlerContext) {
		request(context: context)
		context.fireChannelActive()
	}

	private func request(context: ChannelHandlerContext) {
		guard !requested else { return }
		requested = true
		let request = HTTPRequestHead(
			version: .http1_1,
			method: .GET,
			uri: "/derp",
			headers: HTTPHeaders([
				("Host", authority), ("Upgrade", "DERP"), ("Connection", "Upgrade"),
			])
		)
		context.write(wrapOutboundOut(.head(request)), promise: nil)
		context.writeAndFlush(wrapOutboundOut(.end(nil)), promise: nil)
	}

	func channelRead(
		context: ChannelHandlerContext,
		data: NIOAny
	) {
		guard !completed else {
			if responseDecoder.upgraded { context.fireChannelRead(data) }
			return
		}
		switch unwrapInboundIn(data) {
		case .head(let response):
			// Go derphttp checks the status, not Upgrade/Connection response headers.
			// Its DERP request uses GET; Rust's shared control/DERP helper uses POST.
			if response.status.code != 101 {
				fail(.httpStatus(Int(response.status.code)), context: context)
			}
		case .body:
			fail(.unexpectedEOF, context: context)
		case .end:
			responseDecoder.upgraded = true
			completed = true
			do {
				// Keep this handler as a raw-byte forwarder until deferred replay ends.
				context.pipeline.syncOperations.removeHandler(encoder, promise: nil)
				let channel = context.channel
				let socket = try HTTPTransport.Socket(wrappingChannelSynchronously: channel)
				let result = self.result
				let boundContext = NIOLoopBound(context, eventLoop: context.eventLoop)
				context.pipeline.syncOperations.removeHandler(decoder).map {
					// Decoder removal can be deferred until the current decode call exits.
					// Flush replayed bytes to the async stream even if the original read's
					// completion was delivered before that deferred removal ran.
					// Start downstream of TLS: NIOSSL suppresses empty read completions.
					let context = boundContext.value
					context.fireChannelReadComplete()
					context.pipeline.syncOperations.removeHandler(context: context, promise: nil)
					return socket
				}.cascade(to: result)
			} catch {
				result.fail(ConnectionError.io(String(describing: error)))
				context.close(promise: nil)
			}
		}
	}

	func channelInactive(context: ChannelHandlerContext) {
		fail(.unexpectedEOF, context: context)
		context.fireChannelInactive()
	}

	func errorCaught(
		context: ChannelHandlerContext,
		error: any Error
	) {
		if responseDecoder.upgraded {
			context.fireErrorCaught(error)
		} else {
			fail(.io(String(describing: error)), context: context)
		}
	}

	private func fail(
		_ error: ConnectionError,
		context: ChannelHandlerContext
	) {
		guard !completed else { return }
		completed = true
		result.fail(error)
		context.close(promise: nil)
	}
}
