// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Keys
package import NIOCore

/// An owned share of a frame; its borrowed payload remains valid across later receives.
package struct ReceivedPacket: Sendable {
	package let source: NodePublicKey
	private let frame: RawFrame

	init(frame: consuming RawFrame) {
		source = NodePublicKey(bytes: InlineArray { frame.body[$0] })
		self.frame = frame
	}

	/// An owned share for crossing an async task boundary without copying bytes.
	/// PacketCodec has already validated the 32-byte source prefix.
	package var payloadBuffer: ByteBuffer {
		var buffer = frame.bodyBuffer
		buffer.moveReaderIndex(forwardBy: 32)
		return buffer
	}

	package var payload: Span<UInt8> { frame.body.extracting(32...) }
}
