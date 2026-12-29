// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import CryptoPrimitives

/// The BLAKE2s-256 digest that identifies an authority update.
package struct AUMHash: Sendable, Hashable, Comparable, CustomStringConvertible {
	// Big-endian words, so word order is Go's bytewise order.
	private let words: [4 of UInt64]

	package init?(bytes: [UInt8]) {
		guard bytes.count == 32 else { return nil }
		words = [4 of UInt64] { word in
			(0..<8).reduce(0) { $0 << 8 | UInt64(bytes[word * 8 + $1]) }
		}
	}

	init(hashing message: [UInt8]) {
		let digest = Blake2s256.hash(message.span)
		words = [4 of UInt64] { word in
			(0..<8).reduce(0) { $0 << 8 | UInt64(digest[word * 8 + $1]) }
		}
	}

	package var bytes: [UInt8] {
		(0..<32).map { UInt8(truncatingIfNeeded: words[$0 / 8] >> UInt64(56 - $0 % 8 * 8)) }
	}

	package static func == (
		lhs: Self,
		rhs: Self
	) -> Bool {
		(0..<4).allSatisfy { lhs.words[$0] == rhs.words[$0] }
	}

	package static func < (
		lhs: Self,
		rhs: Self
	) -> Bool {
		for index in 0..<4 where lhs.words[index] != rhs.words[index] {
			return lhs.words[index] < rhs.words[index]
		}
		return false
	}

	package func hash(into hasher: inout Hasher) {
		for index in 0..<4 { hasher.combine(words[index]) }
	}

	private static let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".utf8)

	/// Unpadded RFC 4648 base32, Go's text form on the wire and in file names.
	package var description: String {
		var text: [UInt8] = []
		var buffer: UInt32 = 0
		var bits = 0
		for byte in bytes {
			buffer = buffer << 8 | UInt32(byte)
			bits += 8
			while bits >= 5 {
				bits -= 5
				text.append(Self.alphabet[Int(buffer >> UInt32(bits) & 31)])
			}
		}
		if bits > 0 { text.append(Self.alphabet[Int(buffer << UInt32(5 - bits) & 31)]) }
		return String(decoding: text, as: UTF8.self)
	}

	package init(text: String) throws(TailnetLockError) {
		guard text.utf8.count == 52 else { throw .invalidHashText }
		var bytes: [UInt8] = []
		var buffer: UInt32 = 0
		var bits = 0
		for character in text.utf8 {
			guard let digit = Self.alphabet.firstIndex(of: character) else {
				throw .invalidHashText
			}
			buffer = buffer << 5 | UInt32(digit)
			bits += 5
			if bits >= 8 {
				bits -= 8
				bytes.append(UInt8(truncatingIfNeeded: buffer >> UInt32(bits)))
			}
		}
		// Like Go, the four unused trailing bits are not checked.
		guard let hash = Self(bytes: bytes) else { throw .invalidHashText }
		self = hash
	}
}
