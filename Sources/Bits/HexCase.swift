// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Letter casing for hexadecimal digits A through F.
package enum HexCase: Sendable {
	case lower
	case upper
}

extension HexCase {
	/// Two ASCII bytes, most-significant hexadecimal digit first.
	package func bytes(for byte: UInt8) -> InlineArray<2, UInt8> {
		let alphabetOffset: UInt8 = self == .lower ? 0x61 - 10 : 0x41 - 10
		let high = byte >> 4
		let low = byte & 0x0F
		return [
			high < 10 ? high + 0x30 : high + alphabetOffset,
			low < 10 ? low + 0x30 : low + alphabetOffset,
		]
	}
}

extension HexdumpLine {
	/// ASCII graphic characters are printable; even a space becomes a dot.
	package static func asciiByte(for byte: UInt8) -> UInt8 {
		(0x21...0x7E).contains(byte) ? byte : 0x2E
	}
}
