// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import DERP
import Keys
import NIOCore

extension ParserFuzz {
	/// Independent byte arithmetic checks framing, consumption, errors and re-encoding.
	package static func derp(_ input: Span<UInt8>) {
		let bytes = input.extracting(..<min(input.count, 65_535))
		var source = ByteBuffer()
		source.writeBytes(bytes.bytes)
		for _ in 0..<64 {
			let start = source.readerIndex
			let remaining = bytes.count - start
			let length = remaining >= 5 ? UInt64(dword(bytes, start + 1)) : 0
			do throws(FrameError) {
				guard let frame = try Codec.decode(from: &source) else {
					precondition(remaining < 5 || UInt64(remaining - 5) < length)
					precondition(source.readerIndex == start)
					do throws(FrameError) {
						let final = try Codec.decode(from: &source, atEOF: true)
						precondition(remaining == 0 && final == nil)
					} catch {
						precondition(error == .incompleteFrame && remaining != 0)
					}
					return
				}
				precondition(remaining >= 5 && length <= 1 << 20)
				precondition(frame.header.type.rawValue == bytes[start])
				precondition(UInt64(frame.header.length) == length)
				precondition(frame.body.count == Int(length))
				precondition(source.readerIndex == start + 5 + Int(length))
				equal(frame.body, bytes.extracting((start + 5)..<source.readerIndex))
				switch PacketCodec.receive(frame) {
				case .packet(let packet):
					precondition(bytes[start] == 5 && length >= 32)
					equal(packet.source.bytes, frame.body.extracting(..<32))
					equal(packet.payload, frame.body.extracting(32...))
				case .pong(let payload):
					precondition(bytes[start] == 0x12 && length >= 8)
					equal(payload.span, frame.body.extracting(..<8))
				case .ignore:
					precondition(bytes[start] != 5 || length < 32)
					precondition(bytes[start] != 0x12 || length < 8)
				}
				var encoded = ByteBuffer()
				try Codec.encode(type: frame.header.type, body: frame.body.bytes, to: &encoded)
				equal(encoded.readableBytesUInt8Span, bytes.extracting(start..<source.readerIndex))
			} catch {
				precondition(remaining >= 5 && length > 1 << 20)
				precondition(error == .frameTooLarge(length: length, maximum: 1 << 20))
				precondition(source.readerIndex == start)
				return
			}
		}
	}
}
