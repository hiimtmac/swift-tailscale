// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NIOCore

/// HTTP servers close a finished connection in the same event-loop turn
/// as its last write. Like a socket close, the bridge's full close still sends
/// writes already flushed to it, but the rest of a large write that
/// ``WriteSlicer`` holds above the bridge would fail, because the bridge has
/// never seen it. This handler, installed below every protocol handler, holds a
/// full close until queued bytes have entered TCP. `timeout` bounds the
/// wait so a peer that stops reading cannot retain the connection.
final class CloseDrain: ChannelOutboundHandler {
	typealias OutboundIn = ByteBuffer
	typealias OutboundOut = ByteBuffer

	private let timeout: TimeAmount
	private var outputClosed: EventLoopPromise<Void>?
	private var closing: EventLoopPromise<Void>?
	private var barrier: EventLoopPromise<Void>?
	private var deadline: Scheduled<Void>?
	private var drained = false

	init(timeout: TimeAmount) {
		self.timeout = timeout
	}

	func close(
		context: ChannelHandlerContext,
		mode: CloseMode,
		promise: EventLoopPromise<Void>?
	) {
		switch mode {
		case .input:
			context.close(mode: mode, promise: promise)
		case .output:
			if outputClosed != nil {
				context.close(mode: mode, promise: promise)
				return
			}
			let closed = context.eventLoop.makePromise(of: Void.self)
			outputClosed = closed
			if let promise { closed.futureResult.cascade(to: promise) }
			context.close(mode: mode, promise: closed)
		case .all:
			if let closing {
				if let promise { closing.futureResult.cascade(to: promise) }
				return
			}
			let closing = context.eventLoop.makePromise(of: Void.self)
			self.closing = closing
			if let promise { closing.futureResult.cascade(to: promise) }
			drain(context: context)
		}
	}

	func handlerRemoved(context: ChannelHandlerContext) {
		let delegated = drained
		drained = true
		cancelWait()
		let closing = self.closing
		self.closing = nil
		let outputClosed = self.outputClosed
		self.outputClosed = nil
		outputClosed?.fail(ChannelError.ioOnClosedChannel)
		// A forwarded full close completes after pipeline removal in the bridge.
		// Only an external abort can leave an unforwarded close to finish here.
		if !delegated { closing?.fail(ChannelError.ioOnClosedChannel) }
	}

	private func drain(context: ChannelHandlerContext) {
		let flushed: EventLoopPromise<Void>
		let needsBarrier = outputClosed == nil
		if let outputClosed {
			// A half-close already drains queued output; another write would fail.
			flushed = outputClosed
		} else {
			flushed = context.eventLoop.makePromise(of: Void.self)
			barrier = flushed
		}
		let loop = context.eventLoop.assumeIsolated()
		deadline = loop.scheduleTask(in: timeout) { [weak self, weak context] in
			guard let self, let context else { return }
			self.deadline = nil
			self.finishDrain(context: context)
		}
		// Callbacks must not keep a removed pipeline alive while a writer stops.
		flushed.futureResult.assumeIsolated().whenComplete { [weak self, weak context] _ in
			guard let self, let context else { return }
			self.finishDrain(context: context)
		}
		if needsBarrier, !drained {
			// The bridge completes an empty write once everything queued before it
			// has entered TCP. Install cleanup before a synchronous failure can close.
			context.writeAndFlush(wrapOutboundOut(ByteBuffer()), promise: flushed)
		}
	}

	private func cancelWait() {
		let deadline = self.deadline
		self.deadline = nil
		deadline?.cancel()
		let barrier = self.barrier
		self.barrier = nil
		// A write can be abandoned during channelInactive, after the slicer has
		// already failed its queue. Resolve our promise to release its observers.
		barrier?.fail(ChannelError.ioOnClosedChannel)
	}

	private func finishDrain(context: ChannelHandlerContext) {
		guard !drained, let closing else { return }
		drained = true
		cancelWait()
		// A failed drain means the bytes can no longer be delivered; close anyway.
		context.close(mode: .all, promise: closing)
	}
}
