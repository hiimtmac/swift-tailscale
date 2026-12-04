// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

public import NIOCore

/// NIOSSL emits its final close_notify and closes in the same event-loop turn.
/// A TCP pump cannot synchronously flush that alert like a writable OS socket.
/// Drain only a completed TLS shutdown; TLS failures/timeouts still abort.
@_spi(AdapterSupport) public final class TLSShutdownDrain: ChannelOutboundHandler, Sendable {
	public typealias OutboundIn = ByteBuffer
	public typealias OutboundOut = ByteBuffer

	struct State {
		var shutdownCompleted = false
		var closing: EventLoopPromise<Void>?
		var outputClosed: EventLoopFuture<Void>?
	}

	let state: NIOLoopBoundBox<State>

	public init(eventLoop: any EventLoop) {
		self.state = .makeBoxSendingValue(State(), eventLoop: eventLoop)
	}

	public func close(
		context: ChannelHandlerContext,
		mode: CloseMode,
		promise: EventLoopPromise<Void>?
	) {
		if mode == .output {
			if state.value.outputClosed != nil {
				// Preserve the first drain even if a duplicate half-close fails.
				context.close(mode: mode, promise: promise)
				return
			}
			let closed = context.eventLoop.makePromise(of: Void.self)
			state.value.outputClosed = closed.futureResult
			if let promise { closed.futureResult.cascade(to: promise) }
			context.close(mode: mode, promise: closed)
			return
		}
		guard mode == .all, state.value.shutdownCompleted else {
			context.close(mode: mode, promise: promise)
			return
		}
		if let closing = state.value.closing {
			if let promise { closing.futureResult.cascade(to: promise) }
			return
		}
		let closing = context.eventLoop.makePromise(of: Void.self)
		state.value.closing = closing
		if let promise { closing.futureResult.cascade(to: promise) }
		let drained: EventLoopFuture<Void>
		if let outputClosed = state.value.outputClosed {
			// Half-close already drains output; writing another barrier is illegal.
			drained = outputClosed
		} else {
			let barrier = context.eventLoop.makePromise(of: Void.self)
			// This sits below TLS, so the empty write orders encrypted bytes. It
			// is charged to the existing count limit like any other write.
			context.writeAndFlush(wrapOutboundOut(ByteBuffer()), promise: barrier)
			drained = barrier.futureResult
		}
		drained.assumeIsolated().whenComplete { result in
			let closed = context.eventLoop.makePromise(of: Void.self)
			closed.futureResult.assumeIsolated().whenComplete { closeResult in
				switch result {
				case .success: closing.completeWith(closeResult)
				case .failure(let error): closing.fail(error)
				}
			}
			context.close(promise: closed)
		}
	}
}
