// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import NIOCore

/// A single reader flattens authenticated records into a byte stream. NIO owns
/// socket backpressure; this owner retains unread plaintext across short reads.
package struct ControlNoiseReader: ~Copyable {
	private var codec: ControlRecordCodec<ControlRx>
	private var input: NIOAsyncChannelInboundStream<ByteBuffer>.AsyncIterator
	private var pending: ByteBuffer
	private var plaintext = ByteBuffer()
	private var ended = false
	private var failure: ControlNoiseError?

	package init(
		codec: consuming ControlRecordCodec<ControlRx>,
		inbound: NIOAsyncChannelInboundStream<ByteBuffer>,
		buffered: ByteBuffer = ByteBuffer()
	) {
		self.codec = codec
		input = inbound.makeAsyncIterator()
		pending = buffered
	}

	// The handshake passes its existing iterator on, preserving coalesced records.
	init(
		codec: consuming ControlRecordCodec<ControlRx>,
		input: NIOAsyncChannelInboundStream<ByteBuffer>.AsyncIterator,
		buffered: ByteBuffer
	) {
		self.codec = codec
		self.input = input
		pending = buffered
	}

	/// nil is clean EOF. Empty encrypted records are legal and do not signal EOF.
	package mutating func read(maximumBytes: Int = 4077) async throws(ControlNoiseError) -> ByteBuffer? {
		if let failure { throw failure }
		guard maximumBytes > 0 else { throw .invalidReadSize }
		do {
			try Task.checkCancellation()
			while plaintext.readableBytes == 0 {
				if let record = try codec.decode(from: &pending, atEOF: ended) {
					plaintext = record
					continue
				}
				if ended { return nil }
				let next = try await input.next(isolation: #isolation)
				try Task.checkCancellation()
				guard let bytes = next else {
					ended = true
					continue
				}
				pending.discardReadBytes()
				pending.writeImmutableBuffer(bytes)
			}
			return plaintext.readSlice(length: min(maximumBytes, plaintext.readableBytes))!
		} catch {
			let error = ControlNoiseError.wrapping(error)
			failure = error
			codec.close()
			plaintext.clear()
			pending.clear()
			throw error
		}
	}
}
