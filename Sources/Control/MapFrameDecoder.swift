// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import NIOCore

/// Four-byte little-endian lengths delimit uncompressed JSON map messages.
/// Retains only an incomplete frame, and grows with received bytes, never with
/// an untrusted advertised length. HTTP/2 DATA boundaries are unrelated.
/// See <doc:NetmapUpdates#Framing>.
package struct MapFrameDecoder {
	static let maximumFrameSize: UInt32 = 256 << 20
	private var header: InlineArray<4, UInt8> = InlineArray(repeating: 0)
	private var headerCount = 0
	private var remaining: Int? = nil
	private var body = ByteBuffer()

	package init() {}

	package var bufferedBytes: Int { body.readableBytes }

	/// Consumes bytes of the length-prefixed map stream and returns the next
	/// complete response, or `nil` until one is buffered.
	/// - Parameters:
	///   - input: Stream bytes; consumed bytes are removed.
	///   - onFailure: Receives a content-free ``ControlDecodeFailure``
	///     before ``MapPollingError/invalidResponse`` is thrown.
	package mutating func next(
		from input: inout ByteBuffer,
		onFailure: (ControlDecodeFailure) -> Void = { _ in }
	) throws(MapPollingError) -> MapResponse? {
		let pending: Int
		if let remaining {
			pending = remaining
		} else {
			while headerCount < 4, let byte = input.readInteger(as: UInt8.self) {
				header[headerCount] = byte
				headerCount += 1
			}
			guard headerCount == 4 else { return nil }
			let length =
				UInt32(header[0]) | UInt32(header[1]) << 8
				| UInt32(header[2]) << 16 | UInt32(header[3]) << 24
			// Go v1.104.2 controlclient rejects frames above 256 MiB
			// (maxCompressedMapResponseSize) before buffering; v1.90 and Rust do not.
			guard length > 0, length <= Self.maximumFrameSize else {
				onFailure(ControlDecodeFailure(stage: .frame, kind: length == 0 ? "emptyFrame" : "frameTooLarge"))
				throw .invalidResponse
			}
			pending = Int(length)
		}
		let count = min(pending, input.readableBytes)
		if let slice = input.readSlice(length: count) { body.writeImmutableBuffer(slice) }
		guard count == pending else {
			remaining = pending - count
			return nil
		}
		defer {
			// Release large responses instead of retaining their high-water capacity.
			body = ByteBuffer()
			remaining = nil
			headerCount = 0
		}
		do {
			return try ControlJSON.decode(
				MapResponse.self,
				from: body.readableBytesUInt8Span,
				onFailure: onFailure
			)
		} catch {
			throw .invalidResponse
		}
	}

	package func finish() throws(MapPollingError) {
		guard headerCount == 0, remaining == nil else { throw .truncatedResponse }
	}
}
