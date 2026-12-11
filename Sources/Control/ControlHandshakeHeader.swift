// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// TS2021's fixed 101-byte initiation encoded as a 136-byte padded Base64 header.
/// This is not a general Base64 codec. Packet storage remains inline/borrowed.
package enum ControlHandshakeHeader {
	package static func encode(_ bytes: InlineArray<101, UInt8>) -> String {
		let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".utf8
		let encoded = InlineArray<136, UInt8> { index in
			if index == 135 { return 61 }  // 61: '='; 101 bytes leave one pad.
			let bit = index * 6
			let byte = bit / 8
			let high = UInt16(bytes[byte]) << 8
			let low = byte + 1 < 101 ? UInt16(bytes[byte + 1]) : 0
			// The 6 bits at `bit` within the big-endian 16-bit window starting at `byte`.
			let value = Int(((high | low) >> (10 - bit % 8)) & 63)
			return alphabet[alphabet.index(alphabet.startIndex, offsetBy: value)]
		}
		// Every output byte comes from the ASCII alphabet or padding.
		return String(copying: try! UTF8Span(validating: encoded.span))
	}
}
