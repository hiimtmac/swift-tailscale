// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import JSONSupport

/// Immutable schema buckets narrow matching without owning incoming JSON keys.
/// The existing matcher remains authoritative for the entire key, including
/// Unicode folds and collisions within a bucket.
package struct ControlFieldIndex<Field: ControlRecordField>: Sendable {
	private let buckets: [UInt8: [Field]]

	init(_ fields: [Field]) {
		buckets = Dictionary(grouping: fields) { $0.rawValue.utf8.first ?? 0 }
	}

	func field(for key: UTF8Span) -> Field {
		let bytes = key.span
		guard !bytes.isEmpty else { return .unknown }
		let first: UInt8
		// Fold the first byte as GoJSONField does: UTF-8 C5 BF is U+017F (long s, 's' = 115),
		// E2 84 AA is U+212A (Kelvin sign, 'k' = 107).
		switch bytes[0] {
		case 65...90: first = bytes[0] + 32
		case 0xc5 where bytes.count >= 2 && bytes[1] == 0xbf: first = 115
		case 0xe2 where bytes.count >= 3 && bytes[1] == 0x84 && bytes[2] == 0xaa: first = 107
		default: first = bytes[0]
		}
		guard let candidates = buckets[first] else { return .unknown }
		for candidate in candidates where GoJSONField(candidate.rawValue).matches(key) {
			return candidate
		}
		return .unknown
	}
}
