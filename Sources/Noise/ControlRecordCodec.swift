// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Go controlbase receive limits and terminal authentication policy take precedence.
package import CryptoPrimitives
package import NIOCore

package enum ControlTx: Sendable {}
package enum ControlRx: Sendable {}

/// A direction owns its cipher and monotonically increasing nonce together.
/// The marker type exposes only sending or receiving operations, never both.
/// Wire format and rejection rules: <doc:ControlNoiseTransport>.
package struct ControlRecordCodec<Direction>: ~Copyable, Sendable {
	package static var maximumMessageSize: Int { 4096 }
	package static var maximumPlaintextSize: Int { 4077 }  // 4096 - 3-byte header - 16-byte tag.
	private var cipher: ChaCha20Poly1305?
	private var counter: UInt64

	package init(cipher: consuming ChaCha20Poly1305) {
		self.cipher = consume cipher
		counter = 0
	}

	// Tests exercise endian carries and exhaustion without sending 2^64 frames.
	init(
		key: InlineArray<32, UInt8>,
		nonce: UInt64
	) {
		cipher = ChaCha20Poly1305(key: key)
		counter = nonce
	}

	package mutating func close() {
		cipher = nil
	}

	private mutating func nextNonce() throws(ControlNoiseError) -> InlineArray<12, UInt8> {
		guard counter != .max else { throw .nonceExhausted }
		let value = counter
		counter += 1
		// TS2021 uses big endian; WireGuard and generic Noise counters differ.
		return InlineArray { i in
			i < 4 ? 0 : UInt8(truncatingIfNeeded: value >> ((11 - i) * 8))
		}
	}
}

extension ControlRecordCodec where Direction == ControlTx {
	/// Appends all chunks. Discard destination on error; the cipher is then closed.
	/// An empty write emits no record, matching Rust and Go.
	package mutating func encode(
		_ plaintext: Span<UInt8>,
		into destination: inout ByteBuffer
	) throws(ControlNoiseError) {
		do throws(ControlNoiseError) {
			guard cipher != nil else { throw .closed }
			// Each record adds a 3-byte header and a 16-byte tag; reserve them all once.
			let records = (plaintext.count + Self.maximumPlaintextSize - 1) / Self.maximumPlaintextSize
			destination.reserveCapacity(minimumWritableBytes: plaintext.count + records * 19)
			var offset = 0
			while offset < plaintext.count {
				let count = min(Self.maximumPlaintextSize, plaintext.count - offset)
				let nonce = try nextNonce()
				destination.writeInteger(UInt8(4))  // Go controlbase msgTypeRecord.
				destination.writeInteger(UInt16(count + 16), endianness: .big)
				let start = destination.readableBytes
				destination.writeBytes(plaintext.extracting(offset..<(offset + count)).bytes)
				let tag: InlineArray<16, UInt8>
				do {
					// The safe conversion keeps the mutable view local to this borrow.
					var raw = destination.mutableReadableBytesSpan
					var bytes = MutableSpan<UInt8>(mutating: &raw)
					var message = bytes._mutatingExtracting(start..<(start + count))
					switch cipher {
					case .some(let cipher):
						tag = try cipher.seal(nonce: nonce, authenticating: Span(), inPlace: &message)
					case .none: throw ControlNoiseError.closed
					}
				} catch {
					throw .encryptionFailed
				}
				destination.writeBytes(tag.span.bytes)
				offset += count
			}
		} catch {
			close()
			throw error
		}
	}
}

extension ControlRecordCodec where Direction == ControlRx {
	/// Incomplete input does not consume bytes or a nonce. A complete record owns
	/// its plaintext storage; retained buffers survive later reads and mutation.
	package mutating func decode(
		from source: inout ByteBuffer,
		atEOF: Bool = false
	) throws(ControlNoiseError) -> ByteBuffer? {
		do throws(ControlNoiseError) {
			guard cipher != nil else { throw .closed }
			guard source.readableBytes >= 3 else {
				if atEOF, source.readableBytes > 0 { throw .incompleteFrame }
				return nil
			}
			let length: Int
			do {
				let header = source.readableBytesUInt8Span
				guard header[0] == 4 else { throw .invalidHeader }
				length = Int(header.bytes.load(fromByteOffset: 1, as: UInt16.self).bigEndian)
			}
			// At least the 16-byte tag, at most Go's maxCiphertextSize (4096 - 3).
			guard (16...4093).contains(length) else { throw .invalidLength }
			guard source.readableBytes >= length + 3 else {
				if atEOF { throw .incompleteFrame }
				return nil
			}
			let nonce = try nextNonce()
			source.moveReaderIndex(forwardBy: 3)
			let count = length - 16
			let tag = InlineArray<16, UInt8> { source.readableBytesUInt8Span[count + $0] }
			var plaintext = ByteBuffer()
			plaintext.writeBytes(source.readableBytesUInt8Span.extracting(..<count).bytes)
			source.moveReaderIndex(forwardBy: count + 16)
			do {
				// Copy once into bounded output storage, then decrypt that storage.
				// Retained plaintext therefore does not keep the whole receive buffer.
				var raw = plaintext.mutableReadableBytesSpan
				var message = MutableSpan<UInt8>(mutating: &raw)
				switch cipher {
				case .some(let cipher):
					try cipher.open(nonce: nonce, authenticating: Span(), inPlace: &message, tag: tag)
				case .none: throw ControlNoiseError.closed
				}
			} catch {
				throw .authenticationFailed
			}
			return plaintext
		} catch {
			close()
			throw error
		}
	}
}
