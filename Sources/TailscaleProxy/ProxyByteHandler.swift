// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NIOCore

final class ProxyByteHandler: ChannelInboundHandler, Sendable {
	typealias InboundIn = ByteBuffer
	typealias InboundOut = ProxyMessage

	func channelRead(
		context: ChannelHandlerContext,
		data: NIOAny
	) {
		var bytes = unwrapInboundIn(data)
		while bytes.readableBytes > 0 {
			let slice = bytes.readSlice(length: min(bytes.readableBytes, 16_384))!
			context.fireChannelRead(wrapInboundOut(.bytes(slice)))
		}
	}
}
