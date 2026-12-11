// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Unpadded base64url (RFC 4648 section 5), as Go's `base64.RawURLEncoding`.
enum Base64URL {
	private static let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_".utf8)

	static func encode(_ bytes: [UInt8]) -> String {
		var output: [UInt8] = []
		output.reserveCapacity((bytes.count * 4 + 2) / 3)
		var index = 0
		while index < bytes.count {
			let count = min(3, bytes.count - index)
			var group: UInt32 = 0
			for offset in 0..<3 {
				group = group << 8 | UInt32(offset < count ? bytes[index + offset] : 0)
			}
			for position in 0...count {
				output.append(alphabet[Int(group >> (18 - 6 * UInt32(position)) & 0x3f)])
			}
			index += 3
		}
		return String(decoding: output, as: UTF8.self)
	}

	/// Decodes like Go's non-strict decoder: CR and LF are skipped anywhere,
	/// padding and other characters are rejected, a final single character is
	/// invalid, and unused low bits of the last character are ignored.
	static func decode(_ text: Substring.UTF8View) -> [UInt8]? {
		var output: [UInt8] = []
		var group: UInt32 = 0
		var count = 0
		for character in text {
			let value: UInt8
			switch character {
			case UInt8(ascii: "\r"), UInt8(ascii: "\n"):
				continue
			case UInt8(ascii: "A")...UInt8(ascii: "Z"):
				value = character - UInt8(ascii: "A")
			case UInt8(ascii: "a")...UInt8(ascii: "z"):
				value = character - UInt8(ascii: "a") + 26
			case UInt8(ascii: "0")...UInt8(ascii: "9"):
				value = character - UInt8(ascii: "0") + 52
			case UInt8(ascii: "-"):
				value = 62
			case UInt8(ascii: "_"):
				value = 63
			default:
				return nil
			}
			group = group << 6 | UInt32(value)
			count += 1
			if count == 4 {
				output += [UInt8(group >> 16 & 0xff), UInt8(group >> 8 & 0xff), UInt8(group & 0xff)]
				group = 0
				count = 0
			}
		}
		switch count {
		case 0:
			break
		case 2:
			output.append(UInt8(group >> 4 & 0xff))
		case 3:
			output += [UInt8(group >> 10 & 0xff), UInt8(group >> 2 & 0xff)]
		default:
			return nil
		}
		return output
	}
}
