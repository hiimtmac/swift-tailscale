// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Compatibility
package import BART
public import Serialization
package import SerializationJSON

/// Validated native control-plane address, with inline numeric storage.
package struct IPAddressText: Sendable, Equatable, Comparable, ControlValue {
	package let number: UInt128
	// Keep uncommon zone text indirect so ordinary addresses, prefixes and
	// sockets retain their compact inline layout. Copies share the immutable zone.
	private enum Family: Sendable {
		case v4
		case v6
		indirect case scoped(String)
	}
	private let family: Family
	package var isIPv4: Bool { if case .v4 = family { true } else { false } }
	package var zone: String { if case .scoped(let zone) = family { zone } else { "" } }
	package var bitCount: Int { isIPv4 ? 32 : 128 }

	package init(
		number: UInt128,
		isIPv4: Bool
	) {
		self.number = isIPv4 ? number & UInt128(UInt32.max) : number
		self.family = isIPv4 ? .v4 : .v6
	}

	package init(
		number: UInt128,
		isIPv4: Bool,
		zone: String
	) {
		precondition(!isIPv4 || zone.isEmpty)
		self.number = isIPv4 ? number & UInt128(UInt32.max) : number
		self.family = isIPv4 ? .v4 : zone.isEmpty ? .v6 : .scoped(zone)
	}

	package init(_ text: String) throws(ControlJSONError) {
		try self.init(bytes: ContiguousUTF8(text).utf8Span.span)
	}

	/// Parse borrowed numeric components. Only a present zone needs owned text.
	init(bytes: Span<UInt8>) throws(ControlJSONError) {
		var end = 0
		while end < bytes.count, bytes[end] != 37 { end += 1 }  // 37: '%' starts an IPv6 zone.
		let numeric = try Self(numericBytes: bytes.extracting(..<end))
		if end == bytes.count {
			self = numeric
		} else {
			guard !numeric.isIPv4, end + 1 < bytes.count else { throw .invalidJSON }
			do {
				let zone = try String(copying: UTF8Span(validating: bytes.extracting((end + 1)...)))
				self.init(number: numeric.number, isIPv4: false, zone: zone)
			} catch {
				throw .invalidJSON
			}
		}
	}

	private init(numericBytes bytes: Span<UInt8>) throws(ControlJSONError) {
		var hasColon = false
		#if APPLE_26_SUBSTITUTES
			for bytePosition in bytes.indices {
				let byte = bytes[bytePosition]
				guard byte == 58 else { continue }
				hasColon = true
				break
			}
		#else
			for byte in bytes where byte == 58 {
				hasColon = true
				break
			}
		#endif
		if !hasColon {
			try self.init(number: UInt128(Self.parseIPv4(bytes)), isIPv4: true)
			return
		}
		var words = InlineArray<8, UInt16>(repeating: 0)
		var count = 0
		var compression: Int? = nil
		var index = 0
		if bytes[0] == 58 {
			guard bytes.count >= 2, bytes[1] == 58 else { throw .invalidJSON }
			compression = 0
			index = 2
		}
		while index < bytes.count {
			guard count < 8 else { throw .invalidJSON }
			let start = index
			var dotted = false
			while index < bytes.count, bytes[index] != 58 {
				if bytes[index] == 46 { dotted = true }
				index += 1
			}
			let part = bytes.extracting(start..<index)
			guard !part.isEmpty else { throw .invalidJSON }
			if dotted {
				guard index == bytes.count, count <= 6 else { throw .invalidJSON }
				let v4 = try Self.parseIPv4(part)
				words[count] = UInt16(truncatingIfNeeded: v4 >> 16)
				words[count + 1] = UInt16(truncatingIfNeeded: v4)
				count += 2
			} else {
				guard part.count <= 4 else { throw .invalidJSON }
				var word: UInt16 = 0
				#if APPLE_26_SUBSTITUTES
					for byteIndex in part.indices {
						let byte = part[byteIndex]
						let digit: UInt8
						switch byte {
						case 48...57: digit = byte - 48
						case 65...70: digit = byte - 55
						case 97...102: digit = byte - 87
						default: throw .invalidJSON
						}
						word = word << 4 | UInt16(digit)
					}
				#else
					for byte in part {
						let digit: UInt8
						switch byte {
						case 48...57: digit = byte - 48
						case 65...70: digit = byte - 55
						case 97...102: digit = byte - 87
						default: throw .invalidJSON
						}
						word = word << 4 | UInt16(digit)
					}
				#endif
				words[count] = word
				count += 1
			}
			if index == bytes.count { break }
			index += 1
			guard index < bytes.count else { throw .invalidJSON }
			if bytes[index] == 58 {
				guard compression == nil else { throw .invalidJSON }
				compression = count
				index += 1
			}
		}
		if let leftCount = compression {
			guard count < 8 else { throw .invalidJSON }
			let missing = 8 - count
			if count > leftCount {
				for index in stride(from: count - 1, through: leftCount, by: -1) {
					words[index + missing] = words[index]
				}
			}
			for index in leftCount..<(leftCount + missing) { words[index] = 0 }
		} else {
			guard count == 8 else { throw .invalidJSON }
		}
		var value: UInt128 = 0
		#if APPLE_26_SUBSTITUTES
			let wordSpan = words.span
			for wordIndex in wordSpan.indices {
				let word = wordSpan[wordIndex]
				value = value << 16 | UInt128(word)
			}
		#else
			for word in words { value = value << 16 | UInt128(word) }
		#endif
		self.init(number: value, isIPv4: false)
	}

	private static func parseIPv4(_ bytes: Span<UInt8>) throws(ControlJSONError) -> UInt32 {
		var result: UInt32 = 0
		var index = 0
		for octet in 0..<4 {
			let start = index
			while index < bytes.count, bytes[index] != 46 { index += 1 }
			let part = bytes.extracting(start..<index)
			guard !part.isEmpty, part.count <= 3, part.count == 1 || part[0] != 48 else {
				throw .invalidJSON
			}
			let value = try IPAddressText.parseControlAddressDecimal(part)
			guard value <= 255 else { throw .invalidJSON }
			result = result << 8 | UInt32(value)
			if octet < 3 {
				guard index < bytes.count else { throw .invalidJSON }
				index += 1
			}
		}
		guard index == bytes.count else { throw .invalidJSON }
		return result
	}

	package var address: IPAddress {
		if isIPv4 { return .v4(InlineArray { UInt8(truncatingIfNeeded: number >> ((3 - $0) * 8)) }) }
		return .v6(InlineArray { UInt8(truncatingIfNeeded: number >> ((15 - $0) * 8)) })
	}

	package var text: String {
		let numeric = numericText
		return zone.isEmpty ? numeric : numeric + "%" + zone
	}

	private var numericText: String {
		if isIPv4 {
			return (0..<4).map { String(UInt8(truncatingIfNeeded: number >> ((3 - $0) * 8))) }.joined(
				separator: "."
			)
		}
		// IPv4-mapped ::ffff:a.b.c.d (RFC 4291 §2.5.5.2).
		if number >> 32 == 0xffff {
			return "::ffff:" + Self(number: number, isIPv4: true).text
		}
		let words = InlineArray<8, UInt16> { UInt16(truncatingIfNeeded: number >> ((7 - $0) * 16)) }
		var bestStart = 0
		var bestCount = 0
		var index = 0
		while index < 8 {
			let start = index
			while index < 8, words[index] == 0 { index += 1 }
			if index - start > bestCount {
				bestStart = start
				bestCount = index - start
			}
			if index == start { index += 1 }
		}
		if bestCount < 2 { return (0..<8).map { String(words[$0], radix: 16) }.joined(separator: ":") }
		let left = (0..<bestStart).map { String(words[$0], radix: 16) }.joined(separator: ":")
		let right = ((bestStart + bestCount)..<8).map { String(words[$0], radix: 16) }.joined(
			separator: ":"
		)
		return left + "::" + right
	}

	package static func < (
		lhs: Self,
		rhs: Self
	) -> Bool {
		if lhs.isIPv4 != rhs.isIPv4 { return lhs.isIPv4 }
		if lhs.number != rhs.number { return lhs.number < rhs.number }
		return lhs.zone.utf8.lexicographicallyPrecedes(rhs.zone.utf8)
	}

	package static func == (
		lhs: Self,
		rhs: Self
	) -> Bool {
		lhs.number == rhs.number && lhs.isIPv4 == rhs.isIPv4
			&& lhs.zone.utf8.elementsEqual(rhs.zone.utf8)
	}

	package static func decode<D: JSONDeserializerProtocol & ~Copyable & ~Escapable>(
		from decoder: consuming D,
		context: inout ControlDecodingContext
	) throws(DeserializationError) -> Self {
		try decoder.deserializeString(IPAddressTextVisitor())
	}

	package func encode(
		to encoder: consuming some JSONSerializerProtocol & ~Copyable & ~Escapable,
		context: inout ControlEncodingContext
	) throws(SerializationError) {
		try encoder.serialize(text)
	}
}

/// The decoder borrows unescaped input and owns only strings that need unescaping.
private struct IPAddressTextVisitor: DeserializationStringVisitor {
	typealias DeserializedValue = IPAddressText

	func visitUTF8Bytes(_ text: UTF8Span) throws(DeserializationError) -> IPAddressText {
		do { return try IPAddressText(bytes: text.span) } catch {
			throw .dataCorrupted()
		}
	}
}

extension IPAddressText {
	/// Shared decimal reader for address octets, prefix lengths and ports. Callers
	/// enforce their spelling rules; ports permit arbitrarily many leading zeroes.
	static func parseControlAddressDecimal(_ bytes: Span<UInt8>) throws(ControlJSONError) -> UInt16 {
		guard !bytes.isEmpty else { throw .invalidJSON }
		var value: UInt32 = 0
		#if APPLE_26_SUBSTITUTES
			for index in bytes.indices {
				let byte = bytes[index]
				guard byte >= 48, byte <= 57 else { throw .invalidJSON }
				// The preceding iteration bounded value to UInt16.max, so this fits UInt32.
				value = value * 10 + UInt32(byte - 48)
				guard value <= UInt16.max else { throw .invalidJSON }
			}
		#else
			for byte in bytes {
				guard byte >= 48, byte <= 57 else { throw .invalidJSON }
				// The preceding iteration bounded value to UInt16.max, so this fits UInt32.
				value = value * 10 + UInt32(byte - 48)
				guard value <= UInt16.max else { throw .invalidJSON }
			}
		#endif
		return UInt16(value)
	}
}
