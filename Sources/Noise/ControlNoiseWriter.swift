// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import NIOCore

/// A single writer serializes nonce assignment and the corresponding socket write.
/// NIO writes flush and await backpressure. Any failed write closes the cipher.
package struct ControlNoiseWriter: ~Copyable, Sendable {
	private var codec: ControlRecordCodec<ControlTx>
	private let output: NIOAsyncChannelOutboundWriter<ByteBuffer>

	package init(
		codec: consuming ControlRecordCodec<ControlTx>,
		outbound: NIOAsyncChannelOutboundWriter<ByteBuffer>
	) {
		self.codec = codec
		output = outbound
	}

	package mutating func write(_ bytes: ByteBuffer) async throws(ControlNoiseError) {
		do {
			try Task.checkCancellation()
			var wire = ByteBuffer()
			try codec.encode(bytes.readableBytesUInt8Span, into: &wire)
			if wire.readableBytes > 0 { try await output.write(wire) }
		} catch {
			codec.close()
			throw .wrapping(error)
		}
	}
}
