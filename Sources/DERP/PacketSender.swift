// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Keys
public import NIOCore

/// A shareable producer handle, valid only inside the owning transport scope.
/// Each write contains a whole frame, so simultaneous producers cannot interleave bytes.
package struct PacketSender: Sendable {
	private let writer: NIOAsyncChannelOutboundWriter<ByteBuffer>

	package init(writer: NIOAsyncChannelOutboundWriter<ByteBuffer>) {
		self.writer = writer
	}

	package func send(
		to destination: NodePublicKey,
		packet: ByteBuffer
	) async throws(ClientError) {
		guard !Task.isCancelled else { throw .cancelled }
		// A 5-byte frame header and 32-byte key precede the payload.
		var frame = ByteBufferAllocator().buffer(capacity: 37 + packet.readableBytes)
		try PacketCodec.encode(to: destination, payload: packet.readableBytesSpan, into: &frame)
		try await write(frame)
	}

	/// Encodes every packet into one buffer and writes it once, so a batch costs one
	/// event-loop hop, flush and (up to the TLS record size) one record and syscall.
	/// Go's DERP client likewise buffers frames until its queue is empty.
	package func send(
		contentsOf packets: [(destination: NodePublicKey, packet: ByteBuffer)]
	) async throws(ClientError) {
		guard !Task.isCancelled else { throw .cancelled }
		guard packets.count > 1 else {
			if let only = packets.first { try await send(to: only.destination, packet: only.packet) }
			return
		}
		var frames = ByteBufferAllocator().buffer(capacity: packets.reduce(0) { $0 + 37 + $1.packet.readableBytes })
		for packet in packets {
			try PacketCodec.encode(to: packet.destination, payload: packet.packet.readableBytesSpan, into: &frames)
		}
		try await write(frames)
	}

	package func pong(_ payload: InlineArray<8, UInt8>) async throws(ClientError) {
		var frame = ByteBuffer()
		do { try Codec.encode(type: .pong, body: payload.span.bytes, to: &frame) } catch {
			throw .framing(error)
		}
		try await write(frame)
	}

	package func write(_ frame: ByteBuffer) async throws(ClientError) {
		do {
			try Task.checkCancellation()
			try await writer.write(frame)
		} catch {
			throw .wrapping(error)
		}
	}
}
