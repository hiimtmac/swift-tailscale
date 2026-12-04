// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
import NIOCore
import Noise

/// Holds only wire bytes while the caller finishes Noise with its borrowed key.
/// Socket reads stop at the complete response until HTTP/2 is installed.
final class ControlHandshakeGate: ChannelInboundHandler, RemovableChannelHandler {
	typealias InboundIn = ByteBuffer
	typealias InboundOut = ByteBuffer
	let response: EventLoopPromise<ByteBuffer>
	private var pending = ByteBuffer()
	private var completed = false
	private var failure: RegistrationError?

	init(eventLoop: any EventLoop) {
		response = eventLoop.makePromise()
	}

	func channelRead(
		context: ChannelHandlerContext,
		data: NIOAny
	) {
		guard failure == nil else { return }
		let bytes = unwrapInboundIn(data)
		// Bound already-in-flight input after autoRead is switched off. A peer has
		// received no HTTP/2 requests yet; subsequent reads resume after installation.
		guard bytes.readableBytes <= 1024 * 1024 - pending.readableBytes else {
			fail(.responseTooLarge, context: context)
			return
		}
		pending.writeImmutableBuffer(bytes)
		guard !completed else { return }
		if pending.readableBytes >= 3, !Self.validHeader(pending) {
			fail(.noise, context: context)
			return
		}
		// controlbase response: 3-byte header, then a 32-byte ephemeral key and 16-byte tag.
		if let message = pending.readSlice(length: 51) {
			completed = true
			let channel = context.channel
			channel.setOption(ChannelOptions.autoRead, value: false).whenFailure { error in
				channel.pipeline.fireErrorCaught(error)
				channel.close(promise: nil)
			}
			response.succeed(message)
		}
	}

	private static func validHeader(_ buffer: borrowing ByteBuffer) -> Bool {
		let bytes = buffer.readableBytesUInt8Span
		// Type 2 (response), then the big-endian body length 48.
		return bytes[0] == 2 && bytes[1] == 0 && bytes[2] == 48
	}

	func replay(context: ChannelHandlerContext) throws(RegistrationError) {
		if let failure { throw failure }
		guard completed, context.channel.isActive else { throw .transport }
		if pending.readableBytes > 0 { context.fireChannelRead(wrapInboundOut(pending)) }
		pending.clear()
		context.fireChannelReadComplete()
	}

	func channelInactive(context: ChannelHandlerContext) {
		fail(.transport, context: context)
		context.fireChannelInactive()
	}

	func errorCaught(
		context: ChannelHandlerContext,
		error: any Error
	) {
		fail(.wrapping(error), context: context)
	}

	private func fail(
		_ error: RegistrationError,
		context: ChannelHandlerContext
	) {
		guard failure == nil else { return }
		failure = error
		if !completed {
			completed = true
			response.fail(error)
		}
		context.close(promise: nil)
	}
}
