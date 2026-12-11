// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Serialization

package enum GoJSONSyntax {
	/// The deepest nesting of arrays and objects a project JSON document may have.
	///
	/// swift-serialization accepts 512 levels, but it and the project's visitors
	/// decode each level recursively, and 512 levels exhaust the 512 KiB stack of
	/// an Apple secondary thread. The Rust reference parses with serde_json's
	/// default limit, which accepts 127 levels and rejects the 128th container;
	/// the project keeps that limit. Every JSON entry point runs
	/// ``validatePunctuation(_:)`` before decoding, which enforces it.
	package static let maximumNestingDepth = 127

	/// Check punctuation that the upstream parser currently treats permissively,
	/// and the nesting limit. The decoder and numeric visitors still validate
	/// values and string contents. A bounded stack, sized to
	/// ``maximumNestingDepth``, distinguishes object keys from array values
	/// without a tree.
	package static func validatePunctuation(_ bytes: Span<UInt8>) throws(DeserializationError) {
		var objects = InlineArray<127, Bool>(repeating: false)
		var depth = 0
		var index = 0
		var previous: UInt8 = 0
		while index < bytes.count {
			let byte = bytes[index]
			index += 1
			// ASCII: 9/10/13/32 whitespace, 34 '"', 44 ',', 91/93 '[' ']', 92 '\', 123/125 '{' '}'.
			if byte == 32 || byte == 9 || byte == 10 || byte == 13 { continue }
			// A new object key must begin with an actual quote, including unknown keys.
			// swift-serialization's nextField also requires it; this keeps the rule in
			// the one pass that checks punctuation before any decoding.
			if previous == 44, depth > 0, objects[depth - 1], byte != 34 {
				throw .dataCorrupted()
			}
			switch byte {
			case 123, 91:
				guard depth < maximumNestingDepth else { throw .dataCorrupted() }
				objects[depth] = byte == 123
				depth += 1
			case 125, 93:
				guard previous != 44, depth > 0, objects[depth - 1] == (byte == 125) else {
					throw .dataCorrupted()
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
		guard depth == 0 else { throw .dataCorrupted() }
	}
}
