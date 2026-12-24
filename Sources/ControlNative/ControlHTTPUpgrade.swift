// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
import NIOCore
import NIOHTTP1

final class ControlHTTPUpgrade: ChannelInboundHandler, RemovableChannelHandler {
	typealias InboundIn = HTTPClientResponsePart
	typealias OutboundOut = HTTPClientRequestPart
	static let protocolName = "tailscale-control-protocol"

	struct Connection: Sendable {
		let channel: any Channel
		let gate: NIOLoopBound<ControlHandshakeGate>
	}

	private let authority: String
	private let target: ControlRequestTarget
	private let initiation: String
	private let encoder: HTTPRequestEncoder
	private let responseDecoder: ControlUpgradeDecoder
	private let decoder: ByteToMessageHandler<ControlUpgradeDecoder>
	private let result: EventLoopPromise<Connection>
	private var requestSent = false
	private var completed = false
	private var informational = false

	private init(
		authority: String,
		target: ControlRequestTarget,
		initiation: String,
		encoder: HTTPRequestEncoder,
		responseDecoder: ControlUpgradeDecoder,
		decoder: ByteToMessageHandler<ControlUpgradeDecoder>,
		result: EventLoopPromise<Connection>
	) {
		self.authority = authority
		self.target = target
		self.initiation = initiation
		self.encoder = encoder
		self.responseDecoder = responseDecoder
		self.decoder = decoder
		self.result = result
	}

	static func install(
		on channel: any Channel,
		authority: String,
		target: ControlRequestTarget = .origin,
		initiation: String
	) throws(RegistrationError) -> EventLoopFuture<Connection> {
		let result = channel.eventLoop.makePromise(of: Connection.self)
		do {
			let encoder = HTTPRequestEncoder()
			let response = ControlUpgradeDecoder()
			let decoder = ByteToMessageHandler(response)
			let handler = Self(
				authority: authority,
				target: target,
				initiation: initiation,
				encoder: encoder,
				responseDecoder: response,
				decoder: decoder,
				result: result
			)
			try channel.pipeline.syncOperations.addHandlers(encoder, decoder, handler)
			return result.futureResult
		} catch {
			// The channel closed first; an unsettled promise traps in debug builds.
			let failure = RegistrationError.wrapping(error)
			result.fail(failure)
			throw failure
		}
	}

	func handlerAdded(context: ChannelHandlerContext) {
		if context.channel.isActive { sendRequest(context: context) }
	}

	func channelActive(context: ChannelHandlerContext) {
		sendRequest(context: context)
		context.fireChannelActive()
	}

	private func sendRequest(context: ChannelHandlerContext) {
		guard !requestSent else { return }
		requestSent = true
		let head = HTTPRequestHead(
			version: .http1_1,
			method: .POST,
			uri: target.uri("/ts2021"),
			headers: HTTPHeaders(
				[
					("Host", authority), ("Connection", "Upgrade"), ("Upgrade", Self.protocolName),
					("X-Tailscale-Handshake", initiation), ("Content-Length", "0"),
				] + target.proxyHeaders
			)
		)
		context.write(wrapOutboundOut(.head(head)), promise: nil)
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
		case .head(let head):
			if head.status.code < 200, head.status.code != 101 {
				informational = true
				return
			}
			informational = false
			guard head.status.code == 101 else {
				fail(.httpStatus(Int(head.status.code)), context: context)
				return
			}
			// Go controlhttp requires the exact selected protocol, unlike DERP.
			guard head.headers.first(name: "Upgrade") == Self.protocolName else {
				fail(.invalidResponse, context: context)
				return
			}
		case .body: fail(.invalidResponse, context: context)
		case .end:
			if informational {
				informational = false
				return
			}
			completed = true
			responseDecoder.upgraded = true
			do {
				let gate = ControlHandshakeGate(eventLoop: context.eventLoop)
				try context.pipeline.syncOperations.addHandler(gate)
				let connection = Connection(
					channel: context.channel,
					gate: NIOLoopBound(gate, eventLoop: context.eventLoop)
				)
				context.pipeline.syncOperations.removeHandler(encoder, promise: nil)
				let bound = NIOLoopBound(context, eventLoop: context.eventLoop)
				context.pipeline.syncOperations.removeHandler(decoder).map {
					let context = bound.value
					context.fireChannelReadComplete()
					context.pipeline.syncOperations.removeHandler(context: context, promise: nil)
					return connection
				}.cascade(to: result)
			} catch {
				result.fail(RegistrationError.transport)
				context.close(promise: nil)
			}
		}
	}

	/// A handler added while the channel is closing misses `channelInactive`.
	func handlerRemoved(context: ChannelHandlerContext) {
		fail(.transport, context: context)
	}

	func channelInactive(context: ChannelHandlerContext) {
		fail(.transport, context: context)
		context.fireChannelInactive()
	}

	func errorCaught(
		context: ChannelHandlerContext,
		error: any Error
	) {
		if responseDecoder.upgraded {
			context.fireErrorCaught(error)
		} else {
			fail(.wrapping(error), context: context)
		}
	}

	private func fail(
		_ error: RegistrationError,
		context: ChannelHandlerContext
	) {
		guard !completed else { return }
		completed = true
		result.fail(error)
		context.close(promise: nil)
	}
}
