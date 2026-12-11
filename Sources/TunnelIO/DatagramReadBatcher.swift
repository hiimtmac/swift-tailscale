// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NIOCore

import PlatformLibc

/// Delivers each NIO read cycle as one ordered batch. tailscale-rs drains the
/// socket per readiness event and dispatches groups, while per-datagram async
/// delivery cost several actor round trips per packet. Runs only on the
/// channel's event loop.
final class DatagramReadBatcher: ChannelInboundHandler {
	typealias InboundIn = UDPDriver.Datagram
	typealias InboundOut = [UDPDriver.Datagram]
	private var pending: [UDPDriver.Datagram] = []

	func channelRead(
		context: ChannelHandlerContext,
		data: NIOAny
	) {
		let datagram = unwrapInboundIn(data)
		guard let size = datagram.metadata?.segmentSize, size > 0, datagram.data.readableBytes > size else {
			pending.append(datagram)
			return
		}
		// Split a GRO aggregate into its original datagrams; slices share storage.
		var buffer = datagram.data
		while buffer.readableBytes > 0 {
			guard let segment = buffer.readSlice(length: min(size, buffer.readableBytes)) else { break }
			pending.append(UDPDriver.Datagram(remoteAddress: datagram.remoteAddress, data: segment))
		}
	}

	func channelReadComplete(context: ChannelHandlerContext) {
		flush(context)
		context.fireChannelReadComplete()
	}

	func errorCaught(
		context: ChannelHandlerContext,
		error: any Error
	) {
		// Datagrams already read precede the error, as they did unbatched.
		flush(context)
		// NIO reports a datagram write failing with EMSGSIZE here and keeps the
		// socket open (`isRecoverable`). Only that send is lost, as when Go's
		// magicsock drops it; forwarding the error would end the inbound stream.
		if let failure = error as? IOError, failure.errnoCode == EMSGSIZE, context.channel.isActive { return }
		context.fireErrorCaught(error)
	}

	func channelInactive(context: ChannelHandlerContext) {
		flush(context)
		context.fireChannelInactive()
	}

	private func flush(_ context: ChannelHandlerContext) {
		guard !pending.isEmpty else { return }
		let batch = pending
		pending.removeAll(keepingCapacity: true)
		context.fireChannelRead(wrapInboundOut(batch))
	}
}
