// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Writes the canonical, definite-length CBOR that `fxamacker/cbor` produces:
/// shortest-form arguments. The caller chooses the order of map keys.
package struct CBOREncoder {
	package private(set) var bytes: [UInt8] = []

	package init() {}

	package mutating func head(
		major: UInt8,
		_ argument: UInt64
	) {
		let type = major << 5
		switch argument {
		case 0..<24:
			bytes.append(type | UInt8(argument))
		case 24...0xff:
			bytes += [type | 24, UInt8(argument)]
		case 0x100...0xffff:
			bytes.append(type | 25)
			bytes += (0..<2).reversed().map { UInt8(truncatingIfNeeded: argument >> ($0 * 8)) }
		case 0x1_0000...0xffff_ffff:
			bytes.append(type | 26)
			bytes += (0..<4).reversed().map { UInt8(truncatingIfNeeded: argument >> ($0 * 8)) }
		default:
			bytes.append(type | 27)
			bytes += (0..<8).reversed().map { UInt8(truncatingIfNeeded: argument >> ($0 * 8)) }
		}
	}

	package mutating func map(count: Int) {
		head(major: 5, UInt64(count))
	}

	package mutating func array(count: Int) {
		head(major: 4, UInt64(count))
	}

	package mutating func integer(_ value: Int64) {
		if value >= 0 {
			head(major: 0, UInt64(value))
		} else {
			head(major: 1, UInt64(-1 - value))
		}
	}

	package mutating func text(_ value: String) {
		head(major: 3, UInt64(value.utf8.count))
		bytes += value.utf8
	}

	package mutating func bytes(_ value: Span<UInt8>) {
		head(major: 2, UInt64(value.count))
		for index in value.indices {
			bytes.append(value[index])
		}
	}

	package mutating func boolean(_ value: Bool) {
		// RFC 8949 simple values 21 (true) and 20 (false).
		bytes.append(value ? 0xf5 : 0xf4)
	}

	package mutating func null() {
		// RFC 8949 simple value 22.
		bytes.append(0xf6)
	}

	/// Appends items that another encoder wrote.
	package mutating func append(_ encoded: CBOREncoder) {
		bytes += encoded.bytes
	}
}
