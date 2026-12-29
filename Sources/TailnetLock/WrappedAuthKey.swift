// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Keys

// Go v1.106.3 `tka/sig.go` DecodeWrappedAuthkey.

/// An auth key that carries its own signing authority, so a new node can join a
/// locked tailnet unattended: `KEY--TL` then a credential and its private key.
package struct WrappedAuthKey: Sendable {
	package let authKey: String
	package let credential: NodeKeySignature
	private let privateKey: [UInt8]

	/// Nil for an ordinary key. Go also uses a key with a malformed suffix as it
	/// stands, and control then rejects it.
	package init?(_ text: String) {
		let bytes = Array(text.utf8)
		let marker = Array("--TL".utf8)
		guard
			let start = bytes.indices.first(where: { bytes[$0...].starts(with: marker) }),
			let separator = bytes[(start + marker.count)...].firstIndex(of: UInt8(ascii: "-")),
			let signature = Self.decodeBase64(bytes[(start + marker.count)..<separator]),
			let privateKey = Self.decodeBase64(bytes[(separator + 1)...]), privateKey.count == 64,
			// A malformed signature means the suffix is not signing material.
			let credential = try? NodeKeySignature(serialized: signature.span)
		else { return nil }
		authKey = String(decoding: bytes[..<start], as: UTF8.self)
		self.credential = credential
		self.privateKey = privateKey
	}

	package func sign(_ nodeKey: NodePublicKey) throws(TailnetLockError) -> [UInt8] {
		let key: NetworkLockPrivateKey
		do {
			key = try NetworkLockPrivateKey(bytes: InlineArray { privateKey[$0] })
		} catch {
			throw .invalidKeyLength
		}
		return try NodeKeySignature.signing(nodeKey, by: credential, with: key)
	}

	/// Go's `base64.RawStdEncoding`: no padding, line breaks ignored, and unused
	/// trailing bits unchecked.
	private static func decodeBase64(_ text: ArraySlice<UInt8>) -> [UInt8]? {
		var output: [UInt8] = []
		var buffer: UInt32 = 0
		var bits = 0
		for character in text where character != 0x0a && character != 0x0d {
			let digit: UInt8
			switch character {
			case UInt8(ascii: "A")...UInt8(ascii: "Z"): digit = character - UInt8(ascii: "A")
			case UInt8(ascii: "a")...UInt8(ascii: "z"): digit = character - UInt8(ascii: "a") + 26
			case UInt8(ascii: "0")...UInt8(ascii: "9"): digit = character - UInt8(ascii: "0") + 52
			case UInt8(ascii: "+"): digit = 62
			case UInt8(ascii: "/"): digit = 63
			default: return nil
			}
			buffer = buffer << 6 | UInt32(digit)
			bits += 6
			if bits >= 8 {
				bits -= 8
				output.append(UInt8(truncatingIfNeeded: buffer >> UInt32(bits)))
			}
		}
		// A single leftover character cannot encode a byte.
		return bits == 6 ? nil : output
	}
}
