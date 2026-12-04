// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NIOCore

/// Counts the complete HTTP header, including whitespace, before NIO parses it.
/// Stops at CRLF CRLF so coalesced tunnel bytes do not count against the limit.
final class HTTPHandshakeLimit: ChannelInboundHandler, Sendable {
	typealias InboundIn = ByteBuffer
	struct State {
		var count = 0
		var suffix: UInt32 = 0
		var finished = false
		var rejected = false
		var handedOff = false
		var inputClosed = false
		var context: ChannelHandlerContext?
	}
	let state: NIOLoopBoundBox<State>

	init(eventLoop: any EventLoop) {
		state = NIOLoopBoundBox(State(), eventLoop: eventLoop)
	}

	func handlerAdded(context: ChannelHandlerContext) {
		state.value.context = context
	}

	func handlerRemoved(context: ChannelHandlerContext) {
		state.value.context = nil
	}

	func userInboundEventTriggered(
		context: ChannelHandlerContext,
		event: Any
	) {
		if case .inputClosed = event as? ChannelEvent, state.value.finished, !state.value.handedOff {
			// NIO removes its HTTP decoder on the next event-loop turn. EOF
			// arriving first would make that decoder discard coalesced tunnel
			// bytes. Release EOF only after its remaining bytes are forwarded.
			state.value.inputClosed = true
		} else {
			context.fireUserInboundEventTriggered(event)
		}
	}

	func handoffComplete() {
		state.value.handedOff = true
		if state.value.inputClosed {
			state.value.context?.fireUserInboundEventTriggered(ChannelEvent.inputClosed)
		}
	}

	func channelRead(
		context: ChannelHandlerContext,
		data: NIOAny
	) {
		guard !state.value.rejected else { return }
		if !state.value.finished {
			for byte in unwrapInboundIn(data).readableBytesView {
				state.value.count += 1
				guard state.value.count <= 8192 else {
					state.value.rejected = true
					context.fireErrorCaught(ProxyConnectionError.rejected)
					return
				}
				state.value.suffix = (state.value.suffix << 8) | UInt32(byte)
				if state.value.suffix == 0x0d0a_0d0a { state.value.finished = true; break }
			}
		}
		context.fireChannelRead(data)
	}
}
