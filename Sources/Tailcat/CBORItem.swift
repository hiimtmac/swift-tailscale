// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// One well-formed CBOR data item (RFC 8949), parsed with the limits of the
/// `fxamacker/cbor` v2.9.3 decoder that Go Tailcat uses: at most 32 nested
/// arrays, maps and directly nested tags (a tag's first head does not count),
/// 131072 array elements or map pairs, no
/// trailing bytes, and RFC well-formedness for simple values and indefinite
/// strings. Text bytes are kept unvalidated because Go checks UTF-8 only when it
/// decodes a text string into a typed field, never when it skips one.
indirect enum CBORItem {
	case unsigned(UInt64)
	/// The negative integer `-1 - value`.
	case negative(UInt64)
	case bytes([UInt8])
	case text([UInt8])
	case array([CBORItem])
	case map([(key: CBORItem, value: CBORItem)])
	case tag(UInt64, CBORItem)
	case simple(UInt8)
	case boolean(Bool)
	case null
	case undefined
	/// Any half, single or double precision float; no Tailcat field accepts one.
	case float

	static let maximumNesting = 32
	static let maximumElements = 131_072

	/// Parse exactly one item occupying all of `bytes`.
	init(decoding bytes: Span<UInt8>) throws(CBORError) {
		var reader = CBORReader(bytes: bytes)
		self = try reader.item(depth: 0)
		guard reader.offset == bytes.count else {
			throw .trailingBytes
		}
	}
}

package enum CBORError: Error, Sendable, Equatable {
	case truncated
	case trailingBytes
	case malformed
	case nestingTooDeep
	case tooManyElements
}

private struct CBORReader: ~Escapable {
	let bytes: Span<UInt8>
	var offset = 0

	@_lifetime(copy bytes)
	init(bytes: Span<UInt8>) {
		self.bytes = bytes
	}

	mutating func byte() throws(CBORError) -> UInt8 {
		guard offset < bytes.count else {
			throw .truncated
		}
		defer { offset += 1 }
		return bytes[offset]
	}

	mutating func take(_ count: UInt64) throws(CBORError) -> [UInt8] {
		guard count <= UInt64(bytes.count - offset) else {
			throw .truncated
		}
		let start = offset
		offset += Int(count)
		return (start..<offset).map { bytes[$0] }
	}

	/// The argument for additional information 0...27.
	mutating func argument(_ info: UInt8) throws(CBORError) -> UInt64 {
		switch info {
		case 0..<24:
			return UInt64(info)
		case 24...27:
			var value: UInt64 = 0
			// 24...27: a 1, 2, 4 or 8-byte big-endian argument follows.
			for _ in 0..<(1 << (info - 24)) {
				value = try value << 8 | UInt64(byte())
			}
			return value
		default:
			throw .malformed
		}
	}

	mutating func item(depth: Int) throws(CBORError) -> CBORItem {
		let initial = try byte()
		// RFC 8949 §3: major type in the top 3 bits, additional information in the low 5.
		let major = initial >> 5
		let info = initial & 0x1f
		switch major {
		case 0:
			return try .unsigned(argument(info))
		case 1:
			return try .negative(argument(info))
		case 2, 3:
			let content: [UInt8]
			if info == 31 {
				content = try chunks(major: major)
			} else {
				content = try take(argument(info))
			}
			return major == 2 ? .bytes(content) : .text(content)
		case 4, 5:
			guard depth < CBORItem.maximumNesting else {
				throw .nestingTooDeep
			}
			let count: UInt64? = info == 31 ? nil : try argument(info)
			if let count {
				// Every item occupies at least one byte, so a count beyond the
				// remaining input is truncated rather than worth allocating.
				guard count <= UInt64(CBORItem.maximumElements) else {
					throw .tooManyElements
				}
				guard (major == 4 ? count : count * 2) <= UInt64(bytes.count - offset) else {
					throw .truncated
				}
			}
			if major == 4 {
				var elements: [CBORItem] = []
				while try !finished(count: count, have: elements.count) {
					try elements.append(item(depth: depth + 1))
				}
				return .array(elements)
			}
			var pairs: [(key: CBORItem, value: CBORItem)] = []
			while try !finished(count: count, have: pairs.count) {
				let key = try item(depth: depth + 1)
				try pairs.append((key, item(depth: depth + 1)))
			}
			return .map(pairs)
		case 6:
			guard info != 31 else {
				throw .malformed
			}
			// fxamacker scans nested tag heads iteratively and counts each tag after
			// the first as a nesting level, so a tag chain cannot recurse unbounded.
			var numbers = try [argument(info)]
			var depth = depth
			while offset < bytes.count, bytes[offset] >> 5 == 6 {
				let nested = try byte() & 0x1f
				guard nested != 31 else {
					throw .malformed
				}
				try numbers.append(argument(nested))
				depth += 1
				guard depth <= CBORItem.maximumNesting else {
					throw .nestingTooDeep
				}
			}
			var content = try item(depth: depth)
			for number in numbers.reversed() {
				content = .tag(number, content)
			}
			return content
		default:
			return try simple(info)
		}
	}

	/// For a definite count, whether all elements are read; for an indefinite
	/// container, consumes and reports its break byte.
	mutating func finished(count: UInt64?, have: Int) throws(CBORError) -> Bool {
		if let count {
			return UInt64(have) == count
		}
		guard offset < bytes.count else {
			throw .truncated
		}
		guard bytes[offset] == 0xff else {
			guard have < CBORItem.maximumElements else {
				throw .tooManyElements
			}
			return false
		}
		offset += 1
		return true
	}

	/// Indefinite-length string content: definite chunks of the same major type.
	mutating func chunks(major: UInt8) throws(CBORError) -> [UInt8] {
		var content: [UInt8] = []
		while true {
			let initial = try byte()
			if initial == 0xff {
				return content
			}
			guard initial >> 5 == major, initial & 0x1f != 31 else {
				throw .malformed
			}
			content += try take(argument(initial & 0x1f))
		}
	}

	mutating func simple(_ info: UInt8) throws(CBORError) -> CBORItem {
		switch info {
		case 0..<20:
			return .simple(info)
		case 20, 21:
			return .boolean(info == 21)
		case 22:
			return .null
		case 23:
			return .undefined
		case 24:
			let value = try byte()
			// RFC 8949 section 3.3: values below 32 must use the one-byte form.
			guard value >= 32 else {
				throw .malformed
			}
			return .simple(value)
		case 25...27:
			_ = try argument(info)
			return .float
		default:
			throw .malformed
		}
	}
}
