// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Netstack
import NIOCore

/// Internal NIO boundary: receive directly into owned NIO storage, and borrow
/// its safe span for sends, without intermediate arrays or payload copies.
/// Netstack remains independent of NIO.
struct SocketByteBuffer: SocketReceiveBuffer, SocketSendBuffer {
	let buffer: ByteBuffer

	init(_ buffer: ByteBuffer) {
		self.buffer = buffer
	}

	init(copying bytes: Span<UInt8>) {
		var buffer = ByteBufferAllocator().buffer(capacity: bytes.count)
		buffer.writeBytes(bytes.bytes)
		self.buffer = buffer
	}

	var count: Int { buffer.readableBytes }
	var bytes: Span<UInt8> { buffer.readableBytesUInt8Span }
}
