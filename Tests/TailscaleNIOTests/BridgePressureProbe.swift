// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NIOCore
import Synchronization

final class BridgePressureProbe: ChannelInboundHandler, Sendable {
	typealias InboundIn = ByteBuffer
	let pressure: AsyncStream<Void>.Continuation
	let bytes = Mutex(0)
	let messages = Mutex(0)
	let inboundThreshold: Int

	init(
		pressure: AsyncStream<Void>.Continuation,
		inboundThreshold: Int = .max
	) {
		self.pressure = pressure
		self.inboundThreshold = inboundThreshold
	}

	func channelRead(
		context: ChannelHandlerContext,
		data: NIOAny
	) {
		let buffer = unwrapInboundIn(data)
		bytes.withLock { $0 += buffer.readableBytes }
		let count = messages.withLock {
			$0 += 1; return $0
		}
		context.fireChannelRead(data)
		if count >= inboundThreshold { pressure.yield(()) }
	}

	func channelWritabilityChanged(context: ChannelHandlerContext) {
		if !context.channel.isWritable { pressure.yield(()) }
		context.fireChannelWritabilityChanged()
	}
}
