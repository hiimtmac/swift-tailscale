// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import CBOR

// CTAP2 canonical form: map keys in bytewise order. Callers write struct fields
// in ascending key order.
extension CBOREncoder {
	mutating func unsigned(_ value: UInt64) {
		head(major: 0, value)
	}

	/// A nil Go slice is null, which differs from an empty one in the hash.
	mutating func byteString(_ value: [UInt8]?) {
		guard let value else { return null() }
		bytes(value.span)
	}

	mutating func stringMap(_ entries: [[UInt8]: String]) {
		map(count: entries.count)
		// With the length in the head, bytewise order is shortest first.
		let sorted = entries.sorted {
			$0.key.count == $1.key.count
				? $0.key.lexicographicallyPrecedes($1.key) : $0.key.count < $1.key.count
		}
		for (key, value) in sorted {
			text(String(decoding: key, as: UTF8.self))
			text(value)
		}
	}
}

/// Collects a struct's present fields, so its map head can carry their count.
struct CBORStructWriter {
	private var count = 0
	private var body = CBOREncoder()

	mutating func field(
		_ key: UInt8,
		_ write: (inout CBOREncoder) -> Void
	) {
		count += 1
		body.unsigned(UInt64(key))
		write(&body)
	}

	/// Go's `omitempty` on a byte slice omits both nil and empty.
	mutating func nonempty(
		_ key: UInt8,
		_ value: [UInt8]?
	) {
		guard let value, !value.isEmpty else { return }
		field(key) { $0.byteString(value) }
	}

	func write(to writer: inout CBOREncoder) {
		writer.map(count: count)
		writer.append(body)
	}
}
