// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Compatibility
package import Serialization

/// Match an ASCII schema key using Go's Unicode simple folding. Long-s and
/// Kelvin sign join ASCII folds; expanding folds such as sharp-s do not.
package struct GoJSONField: DeserializationField {
	let name: String

	package init(_ lowercaseName: String) {
		name = lowercaseName
	}

	package static func field(for key: UTF8Span) throws(DeserializationError) -> Self {
		Self(String(copying: key))
	}

	package func withUTF8Span<T: ~Copyable, E>(_ body: (UTF8Span) throws(E) -> T) throws(E) -> T {
		try body(ContiguousUTF8(name).utf8Span)
	}

	package func matches(_ key: UTF8Span) -> Bool {
		let input = key.span
		let expectedUTF8 = ContiguousUTF8(name)
		let expected = expectedUTF8.utf8Span.span
		// UTF-8 C5 BF is U+017F (long s, folds to 's' = 115); E2 84 AA is U+212A
		// (Kelvin sign, folds to 'k' = 107). ASCII 65...90 is 'A'-'Z'.
		var index = 0
		#if APPLE_26_SUBSTITUTES
			for byteIndex in expected.indices {
				let byte = expected[byteIndex]
				guard index < input.count else { return false }
				let actual = input[index]
				if actual >= 65, actual <= 90 {
					guard actual + 32 == byte else { return false }
					index += 1
				} else if actual == 0xc5, index + 1 < input.count, input[index + 1] == 0xbf {
					guard byte == 115 else { return false }
					index += 2
				} else if actual == 0xe2, index + 2 < input.count,
					input[index + 1] == 0x84, input[index + 2] == 0xaa
				{
					guard byte == 107 else { return false }
					index += 3
				} else {
					guard actual == byte else { return false }
					index += 1
				}
			}
		#else
			for byte in expected {
				guard index < input.count else { return false }
				let actual = input[index]
				if actual >= 65, actual <= 90 {
					guard actual + 32 == byte else { return false }
					index += 1
				} else if actual == 0xc5, index + 1 < input.count, input[index + 1] == 0xbf {
					guard byte == 115 else { return false }
					index += 2
				} else if actual == 0xe2, index + 2 < input.count,
					input[index + 1] == 0x84, input[index + 2] == 0xaa
				{
					guard byte == 107 else { return false }
					index += 3
				} else {
					guard actual == byte else { return false }
					index += 1
				}
			}
		#endif
		return index == input.count
	}
}
