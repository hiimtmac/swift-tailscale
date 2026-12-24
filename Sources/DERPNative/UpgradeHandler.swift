// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import DERP
import NIOCore
import NIOHTTP1

/// What one DERP upgrade protocol decides: the request it sends, whether a
/// response accepts it and the framing that carries DERP bytes afterwards.
/// ``UpgradeHandler`` owns the pipeline changes common to every protocol.
protocol UpgradeRequest {
	init(authority: String)
	/// The `GET /derp` request head.
	var head: HTTPRequestHead { get }
	/// Nil when `response` accepts the upgrade.
	func verify(_ response: HTTPResponseHead) -> ConnectionError?
	/// Handlers inserted after the upgrade handler once the response is
	/// accepted, carrying raw DERP bytes in both directions.
	func framingHandlers() -> [any ChannelHandler]
}

extension UpgradeRequest {
	/// Installs the upgrade; must run on the channel's event loop. The future
	/// completes once the response is accepted and DERP bytes, including any
	/// that arrived with the response, reach the returned socket.
	static func install(
		on channel: any Channel,
		authority: String
	) throws(ConnectionError) -> EventLoopFuture<HTTPTransport.Socket> {
		try UpgradeHandler.install(Self(authority: authority), on: channel)
	}
}

/// Event-loop-confined upgrade adapter. NIO parses HTTP; this handler only
/// decides when the pipeline changes protocols. Application code receives an
/// async byte stream.
final class UpgradeHandler<Request: UpgradeRequest>: ChannelInboundHandler, RemovableChannelHandler {
	typealias InboundIn = HTTPClientResponsePart
	typealias OutboundOut = HTTPClientRequestPart

	private let request: Request
	private let encoder: HTTPRequestEncoder
	private let responseDecoder: UpgradeResponseDecoder
	private let decoder: ByteToMessageHandler<UpgradeResponseDecoder>
	private let result: EventLoopPromise<HTTPTransport.Socket>
	private var completed = false
	private var requested = false
	private var accepted = false

	private init(
		request: Request,
		encoder: HTTPRequestEncoder,
		responseDecoder: UpgradeResponseDecoder,
		decoder: ByteToMessageHandler<UpgradeResponseDecoder>,
		result: EventLoopPromise<HTTPTransport.Socket>
	) {
		self.request = request
		self.encoder = encoder
		self.responseDecoder = responseDecoder
		self.decoder = decoder
		self.result = result
	}

	static func install(
		_ request: Request,
		on channel: any Channel
	) throws(ConnectionError) -> EventLoopFuture<HTTPTransport.Socket> {
		let result = channel.eventLoop.makePromise(of: HTTPTransport.Socket.self)
		let encoder = HTTPRequestEncoder()
		let responseDecoder = UpgradeResponseDecoder()
		let decoder = ByteToMessageHandler(responseDecoder)
		let handler = UpgradeHandler(
			request: request,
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
		if context.channel.isActive { sendRequest(context: context) }
	}

	func channelActive(context: ChannelHandlerContext) {
		sendRequest(context: context)
		context.fireChannelActive()
	}

	/// Exactly one request, whether installed before or after activation.
	private func sendRequest(context: ChannelHandlerContext) {
		guard !requested else { return }
		requested = true
		context.write(wrapOutboundOut(.head(request.head)), promise: nil)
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
			// A rejected response fails at once, without collecting its body.
			if let error = request.verify(response) {
				fail(error, context: context)
			} else {
				accepted = true
			}
		case .body:
			fail(.unexpectedEOF, context: context)
		case .end:
			guard accepted else {
				fail(.unexpectedEOF, context: context)
				return
			}
			responseDecoder.upgraded = true
			completed = true
			do {
				// The framing follows this handler; the raw-byte forwarding above
				// feeds it any bytes that arrived with the response.
				try context.pipeline.syncOperations.addHandlers(request.framingHandlers(), position: .after(self))
				context.pipeline.syncOperations.removeHandler(encoder, promise: nil)
				let socket = try HTTPTransport.Socket(wrappingChannelSynchronously: context.channel)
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

	/// A handler added while the channel is closing misses `channelInactive`.
	func handlerRemoved(context: ChannelHandlerContext) {
		fail(.unexpectedEOF, context: context)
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
