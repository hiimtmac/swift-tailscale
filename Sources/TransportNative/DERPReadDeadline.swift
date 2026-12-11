// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import NIOCore

/// D15: closes a DERP connection after 120 seconds without receiving a byte,
/// as Go's `derp.Client.Recv` does with `recvTimeout(120 * time.Second)`
/// (`derp/derp_client.go`) against the server's 60-second keepalives. Any
/// received bytes count, keepalive frames included, because the handler sits
/// in front of TLS. tailscale-rs v0.7.1 has no receive deadline
/// (`ts_derp/src/client.rs`, "TODO handle KeepAlive timer").
package enum DERPReadDeadline {
	/// Go's DERP client receive timeout.
	package static var timeout: TimeAmount { .seconds(120) }

	/// The timeout fired before any byte arrived.
	package struct Expired: Error, Equatable {}

	/// Install at the front of `channel`'s pipeline. Call on its event loop.
	package static func install(on channel: any Channel, timeout: TimeAmount = timeout) throws {
		try channel.pipeline.syncOperations.addHandler(Handler(timeout: timeout), position: .first)
	}

	/// Uses the event loop's clock, unlike NIO's `IdleStateHandler`, which reads
	/// the wall clock. One timer is kept and moved forward on expiry, rather
	/// than rescheduled for every read.
	final class Handler: ChannelInboundHandler, RemovableChannelHandler {
		typealias InboundIn = ByteBuffer
		typealias InboundOut = ByteBuffer

		private let timeout: TimeAmount
		private var lastRead: NIODeadline?
		private var timer: Scheduled<Void>?

		init(timeout: TimeAmount) {
			self.timeout = timeout
		}

		func handlerAdded(context: ChannelHandlerContext) {
			if context.channel.isActive { start(context) }
		}

		func handlerRemoved(context: ChannelHandlerContext) {
			timer?.cancel()
			timer = nil
		}

		func channelActive(context: ChannelHandlerContext) {
			start(context)
			context.fireChannelActive()
		}

		func channelInactive(context: ChannelHandlerContext) {
			timer?.cancel()
			timer = nil
			context.fireChannelInactive()
		}

		func channelRead(context: ChannelHandlerContext, data: NIOAny) {
			lastRead = context.eventLoop.now
			context.fireChannelRead(data)
		}

		private func start(_ context: ChannelHandlerContext) {
			guard timer == nil else { return }
			lastRead = context.eventLoop.now
			schedule(context, at: context.eventLoop.now + timeout)
		}

		private func schedule(_ context: ChannelHandlerContext, at deadline: NIODeadline) {
			let loopBound = NIOLoopBound((self, context), eventLoop: context.eventLoop)
			timer = context.eventLoop.scheduleTask(deadline: deadline) {
				let (handler, context) = loopBound.value
				handler.expire(context)
			}
		}

		private func expire(_ context: ChannelHandlerContext) {
			timer = nil
			guard context.channel.isActive, let lastRead else { return }
			let due = lastRead + timeout
			if context.eventLoop.now < due {
				schedule(context, at: due)
				return
			}
			context.fireErrorCaught(Expired())
			context.close(promise: nil)
		}
	}
}
