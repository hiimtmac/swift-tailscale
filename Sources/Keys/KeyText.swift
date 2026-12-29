// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Compatibility

/// Shared ASCII codec. Byte lengths, prefix precedence, and hex acceptance follow Go.
enum KeyText {
	static func parse<let count: Int>(
		_ text: String,
		prefix: String,
		alternatePrefix: String? = nil
	) throws(KeyParseError) -> InlineArray<count, UInt8> {
		try parse(ContiguousUTF8(text).utf8Span.span, prefix: prefix, alternatePrefix: alternatePrefix)
	}

	static func parse<let count: Int>(
		_ input: Span<UInt8>,
		prefix: String,
		alternatePrefix: String? = nil
	) throws(KeyParseError) -> InlineArray<count, UInt8> {
		let primaryUTF8 = ContiguousUTF8(prefix)
		let primary = primaryUTF8.utf8Span.span
		var offset: Int
		if hasPrefix(input, prefix: primary) {
			offset = primary.count + 1
		} else if let alternatePrefix {
			let alternateUTF8 = ContiguousUTF8(alternatePrefix)
			let alternate = alternateUTF8.utf8Span.span
			guard hasPrefix(input, prefix: alternate) else { throw .badPrefix }
			offset = alternate.count + 1
		} else {
			throw .badPrefix
		}
		guard input.count - offset == count * 2 else { throw .wrongLength }
		var result = InlineArray<count, UInt8>(repeating: 0)
		for i in 0..<count {
			guard let high = nibble(input[offset]), let low = nibble(input[offset + 1]) else {
				throw .invalidFormat
			}
			result[i] = (high << 4) | low
			offset += 2
		}
		return result
	}

	private static func hasPrefix(
		_ input: Span<UInt8>,
		prefix: Span<UInt8>
	) -> Bool {
		// 58: ASCII ':' separating the type prefix from the hex digits.
		guard input.count > prefix.count, input[prefix.count] == 58 else { return false }
		for i in 0..<prefix.count where input[i] != prefix[i] { return false }
		return true
	}

	private static func nibble(_ byte: UInt8) -> UInt8? {
		// ASCII '0'-'9', 'A'-'F' and 'a'-'f'.
		switch byte {
		case 48...57: byte - 48
		case 65...70: byte - 55
		case 97...102: byte - 87
		default: nil
		}
	}

	static func format(
		_ bytes: Span<UInt8>,
		prefix: String
	) -> String {
		let utf8 = ContiguousUTF8(prefix)
		let prefixBytes = utf8.utf8Span.span
		return withTemporaryAllocation(
			of: UInt8.self,
			capacity: prefixBytes.count + 1 + bytes.count * 2
		) {
			output in
			#if APPLE_26_SUBSTITUTES
				for index in prefixBytes.indices { output.append(prefixBytes[index]) }
			#else
				for byte in prefixBytes { output.append(byte) }
			#endif
			output.append(58)
			#if APPLE_26_SUBSTITUTES
				for index in bytes.indices {
					let byte = bytes[index]
					let high = byte >> 4
					let low = byte & 15
					output.append(high < 10 ? high + 48 : high + 87)
					output.append(low < 10 ? low + 48 : low + 87)
				}
			#else
				for byte in bytes {
					let high = byte >> 4
					let low = byte & 15
					output.append(high < 10 ? high + 48 : high + 87)
					output.append(low < 10 ? low + 48 : low + 87)
				}
			#endif
			// Prefixes and digits above are ASCII; validation cannot fail.
			return String(copying: try! UTF8Span(validating: output.span))
		}
	}
}
