// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import NIOCore

/// Incremental framing only: message body validation belongs to the client layer.
package enum Codec {
	/// Go Client.Recv's limit, including any key/nonce prefix but excluding the header.
	package static let maximumReceivedBodyLength: UInt32 = 1 << 20
	/// Go WriteFrame's general sanity limit; message-specific limits are tighter.
	package static let maximumSentBodyLength: UInt32 = 10 << 20

	/// Returns one complete frame. Incomplete input and errors leave the reader index unchanged.
	/// At EOF, a nonempty partial frame is an error rather than a request for more bytes.
	package static func decode(
		from source: inout ByteBuffer,
		atEOF: Bool = false
	) throws(FrameError) -> RawFrame? {
		guard source.readableBytes >= Header.byteCount else {
			if atEOF, source.readableBytes != 0 { throw .incompleteFrame }
			return nil
		}
		let header = Header(validated: source.readableBytesSpan)
		guard header.length <= maximumReceivedBodyLength else {
			throw .frameTooLarge(length: UInt64(header.length), maximum: maximumReceivedBodyLength)
		}
		let length = Int(header.length)
		guard source.readableBytes - Header.byteCount >= length else {
			if atEOF { throw .incompleteFrame }
			return nil
		}
		source.moveReaderIndex(forwardBy: Header.byteCount)
		// The completeness check above guarantees that readSlice succeeds, even for an empty body.
		let body = source.readSlice(length: length)!
		return RawFrame(header: header, storage: body)
	}

	/// Appends one frame without first joining body and payload in a temporary allocation.
	/// Deriving the header length here makes inconsistent header/body pairs unrepresentable.
	package static func encode(
		type: FrameType,
		body: RawSpan,
		extraPayload: RawSpan = RawSpan(),
		to destination: inout ByteBuffer
	) throws(FrameError) {
		// Each span count fits in a nonnegative Int, so their sum fits in UInt64.
		let length = UInt64(body.byteCount) + UInt64(extraPayload.byteCount)
		guard length <= maximumSentBodyLength else {
			throw .frameTooLarge(length: length, maximum: maximumSentBodyLength)
		}
		destination.reserveCapacity(minimumWritableBytes: Header.byteCount + Int(length))
		// One fixed-size append avoids repeating ByteBuffer's write preparation.
		// Like Rust's RawHeader, these five bytes own only the wire header.
		let header: InlineArray<5, UInt8> = [
			type.rawValue,
			UInt8(truncatingIfNeeded: length >> 24),
			UInt8(truncatingIfNeeded: length >> 16),
			UInt8(truncatingIfNeeded: length >> 8),
			UInt8(truncatingIfNeeded: length),
		]
		destination.writeBytes(header.span.bytes)
		destination.writeBytes(body)
		destination.writeBytes(extraPayload)
	}
}
