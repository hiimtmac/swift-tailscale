// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Wire

extension ParserFuzz {
	/// An independent byte-arithmetic oracle checks values, exact error precedence,
	/// cursor progress and permanent termination, including unaligned inputs.
	static func tcpOptions(_ bytes: Span<UInt8>) {
		var iterator = TCPOptionsIterator(bytes)
		var offset = 0
		while offset < bytes.count {
			let id = bytes[offset]
			let available = bytes.count - offset
			var length = 1
			var expectedError: TCPOptionReadError?
			switch id {
			case 0, 1: break
			case 2, 3, 4, 8:
				length = id == 2 ? 4 : id == 3 ? 3 : id == 4 ? 2 : 10
				if available < length {
					expectedError = .unexpectedEnd(optionID: id, expected: UInt8(length), actual: available)
				} else if Int(bytes[offset + 1]) != length {
					expectedError = .unexpectedSize(optionID: id, size: bytes[offset + 1])
				}
			case 5:
				if available == 1 {
					expectedError = .unexpectedEnd(optionID: id, expected: 2, actual: 1)
				} else {
					length = Int(bytes[offset + 1])
					if length < 10 || length > 34 || (length - 2) % 8 != 0 {
						expectedError = .unexpectedSize(optionID: id, size: UInt8(length))
					} else if available < length {
						expectedError = .unexpectedEnd(optionID: id, expected: UInt8(length), actual: available)
					}
				}
			default: expectedError = .unknownID(id)
			}
			do {
				let value = try iterator.next()
				precondition(expectedError == nil)
				if id == 0 {
					precondition(value == nil && iterator.rest.isEmpty)
					break
				}
				switch value {
				case .noop: precondition(id == 1)
				case .maximumSegmentSize(let size):
					precondition(id == 2 && size == word(bytes, offset + 2))
				case .windowScale(let shift): precondition(id == 3 && shift == bytes[offset + 2])
				case .selectiveAcknowledgmentPermitted: precondition(id == 4)
				case .selectiveAcknowledgment(let blocks):
					precondition(id == 5 && blocks.count == (length - 2) / 8)
					for index in 0..<blocks.count {
						precondition(blocks[index].leftEdge == dword(bytes, offset + 2 + index * 8))
						precondition(blocks[index].rightEdge == dword(bytes, offset + 6 + index * 8))
					}
				case .timestamp(let value, let echo):
					precondition(id == 8 && value == dword(bytes, offset + 2))
					precondition(echo == dword(bytes, offset + 6))
				case nil: preconditionFailure("Option iteration stopped before END")
				}
				offset += length
				equal(iterator.rest, bytes.extracting(offset...))
			} catch {
				precondition(error == expectedError && iterator.rest.isEmpty)
				break
			}
		}
		do {
			let next = try iterator.next()
			let repeated = try iterator.next()
			precondition(next == nil && repeated == nil)
			precondition(iterator.rest.isEmpty)
		} catch {
			preconditionFailure("TCP option error repeated after termination")
		}
	}
}
