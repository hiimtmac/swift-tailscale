// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import DERP
import NIOCore
import NIOHTTP1

/// `Upgrade: DERP`, after which the socket carries DERP bytes unframed.
struct HTTPUpgrade: UpgradeRequest {
	let head: HTTPRequestHead

	init(authority: String) {
		head = HTTPRequestHead(
			version: .http1_1,
			method: .GET,
			uri: "/derp",
			headers: HTTPHeaders([
				("Host", authority), ("Upgrade", "DERP"), ("Connection", "Upgrade"),
			])
		)
	}

	/// Go derphttp checks the status, not Upgrade/Connection response headers.
	/// Its DERP request uses GET; Rust's shared control/DERP helper uses POST.
	func verify(_ response: HTTPResponseHead) -> ConnectionError? {
		response.status.code == 101 ? nil : .httpStatus(Int(response.status.code))
	}

	func framingHandlers() -> [any ChannelHandler] { [DERPReadBuffer()] }
}

/// NIOSSL reuses its plaintext buffer after firing a read. If the async
/// reader still holds it, the next decrypt copies the full buffer capacity.
/// Hand off just the readable bytes so that TLS can reuse its storage.
private final class DERPReadBuffer: ChannelInboundHandler {
	typealias InboundIn = ByteBuffer
	typealias InboundOut = ByteBuffer

	func channelRead(
		context: ChannelHandlerContext,
		data: NIOAny
	) {
		let bytes = context.channel.allocator.buffer(buffer: unwrapInboundIn(data))
		context.fireChannelRead(wrapInboundOut(bytes))
	}
}
