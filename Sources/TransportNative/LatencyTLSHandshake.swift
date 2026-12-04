// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NIOCore
import NIOTLS

/// Confined to the event loop. The first sample starts after TLS completes.
final class LatencyTLSHandshake: ChannelInboundHandler, RemovableChannelHandler {
	typealias InboundIn = ByteBuffer
	private var promise: EventLoopPromise<Void>?

	init(_ promise: EventLoopPromise<Void>) {
		self.promise = promise
	}

	func userInboundEventTriggered(
		context: ChannelHandlerContext,
		event: Any
	) {
		if case .handshakeCompleted = event as? TLSUserEvent {
			promise?.succeed(())
			promise = nil
		}
		context.fireUserInboundEventTriggered(event)
	}

	func fail(_ error: any Error) {
		promise?.fail(error)
		promise = nil
	}

	func handlerAdded(context: ChannelHandlerContext) {
		if !context.channel.isActive { fail(NetworkCheckError.io) }
	}

	func handlerRemoved(context: ChannelHandlerContext) {
		fail(NetworkCheckError.io)
	}

	func errorCaught(
		context: ChannelHandlerContext,
		error: any Error
	) {
		fail(error)
		context.fireErrorCaught(error)
	}

	func channelInactive(context: ChannelHandlerContext) {
		fail(NetworkCheckError.io)
		context.fireChannelInactive()
	}
}
