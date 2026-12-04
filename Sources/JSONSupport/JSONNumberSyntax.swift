// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import NewCodable

/// Validate numeric spelling without narrowing the value or exponent. Unknown
/// and opaque numbers may exceed every built-in numeric representation.
package enum JSONNumberSyntax {
	package static func validate(_ text: UTF8Span) throws(CodingError.Decoding) {
		let bytes = text.span
		var index = 0
		// ASCII: 43 '+', 45 '-', 46 '.', 48...57 digits, 69/101 'E'/'e'.
		if index < bytes.count, bytes[index] == 45 { index += 1 }
		guard index < bytes.count else { throw .init(kind: .dataCorrupted) }
		if bytes[index] == 48 {
			index += 1
		} else {
			guard bytes[index] >= 49, bytes[index] <= 57 else { throw .init(kind: .dataCorrupted) }
			repeat { index += 1 } while index < bytes.count && bytes[index] >= 48 && bytes[index] <= 57
		}
		if index < bytes.count, bytes[index] == 46 {
			index += 1
			let start = index
			while index < bytes.count, bytes[index] >= 48, bytes[index] <= 57 { index += 1 }
			guard index > start else { throw .init(kind: .dataCorrupted) }
		}
		if index < bytes.count, bytes[index] == 101 || bytes[index] == 69 {
			index += 1
			if index < bytes.count, bytes[index] == 43 || bytes[index] == 45 { index += 1 }
			let start = index
			while index < bytes.count, bytes[index] >= 48, bytes[index] <= 57 { index += 1 }
			guard index > start else { throw .init(kind: .dataCorrupted) }
		}
		guard index == bytes.count else { throw .init(kind: .dataCorrupted) }
	}
}
