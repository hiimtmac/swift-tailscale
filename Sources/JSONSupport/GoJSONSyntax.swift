// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import NewCodable

package enum GoJSONSyntax {
	/// Check punctuation that the upstream parser currently treats permissively.
	/// The decoder and numeric visitors still validate values and string contents.
	/// A bounded stack distinguishes object keys from array values without a tree.
	package static func validatePunctuation(_ bytes: Span<UInt8>) throws(CodingError.Decoding) {
		var objects = InlineArray<512, Bool>(repeating: false)
		var depth = 0
		var index = 0
		var previous: UInt8 = 0
		while index < bytes.count {
			let byte = bytes[index]
			index += 1
			// ASCII: 9/10/13/32 whitespace, 34 '"', 44 ',', 91/93 '[' ']', 92 '\', 123/125 '{' '}'.
			if byte == 32 || byte == 9 || byte == 10 || byte == 13 { continue }
			// decodeEachField can retain its previous foundQuote after a comma.
			// A new object key must begin with an actual quote, including unknown keys.
			if previous == 44, depth > 0, objects[depth - 1], byte != 34 {
				throw .init(kind: .dataCorrupted)
			}
			switch byte {
			case 123, 91:
				guard depth < objects.count else { throw .init(kind: .dataCorrupted) }
				objects[depth] = byte == 123
				depth += 1
			case 125, 93:
				guard previous != 44, depth > 0, objects[depth - 1] == (byte == 125) else {
					throw .init(kind: .dataCorrupted)
				}
				depth -= 1
			case 34:
				while index < bytes.count {
					let character = bytes[index]
					index += 1
					if character == 34 { break }
					if character == 92, index < bytes.count { index += 1 }
				}
			default: break
			}
			previous = byte
		}
		guard depth == 0 else { throw .init(kind: .dataCorrupted) }
	}
}
