// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// An optional 256-bit WireGuard pre-shared key, mixed into the handshake
/// (Noise IKpsk2). Current Go servers always put a nonzero key in their
/// addresses, which makes the whole address a secret; the zero key disables
/// the layer for old addresses.
package struct PresharedKey: Sendable {
	package static let zero = PresharedKey(bytes: .init(repeating: 0))
	package static let textPrefix = "psk:"

	package let bytes: InlineArray<32, UInt8>

	package init(bytes: InlineArray<32, UInt8>) {
		self.bytes = bytes
	}

	/// A new random nonzero key.
	package static func random() -> PresharedKey {
		var generator = SystemRandomNumberGenerator()
		while true {
			let key = PresharedKey(bytes: InlineArray { _ in generator.next() })
			if !key.isZero {
				return key
			}
		}
	}

	/// Go `hybridPresharedKeyLen`: a hybrid address carries only the first 128
	/// bits. The key there only keeps strangers who know the server's public
	/// key, such as a DERP operator, out of the tunnel; the ML-KEM exchange,
	/// not the key, gives the post-quantum protection.
	package static let hybridCount = 16

	/// Go `PresharedKey.ForHybrid`: the first 128 bits, zero-padded. Both peers
	/// of a hybrid handshake use this form.
	package var forHybrid: PresharedKey {
		PresharedKey(bytes: InlineArray { $0 < Self.hybridCount ? bytes[$0] : 0 })
	}

	/// Constant-time, as Go's `PresharedKey.IsZero`.
	package var isZero: Bool {
		self == .zero
	}

	/// Parses Go's text form, `psk:` followed by 64 hex digits of either case.
	package init?(text: String) {
		let utf8 = Array(text.utf8)
		guard utf8.count == Self.textPrefix.utf8.count + 64, utf8.starts(with: Self.textPrefix.utf8) else {
			return nil
		}
		var bytes = InlineArray<32, UInt8>(repeating: 0)
		for index in 0..<32 {
			guard let high = Self.nibble(utf8[4 + 2 * index]), let low = Self.nibble(utf8[5 + 2 * index]) else {
				return nil
			}
			bytes[index] = high << 4 | low
		}
		self.init(bytes: bytes)
	}

	package var text: String {
		let digits = Array("0123456789abcdef".utf8)
		var output = Array(Self.textPrefix.utf8)
		for index in 0..<32 {
			output += [digits[Int(bytes[index] >> 4)], digits[Int(bytes[index] & 0xf)]]
		}
		return String(decoding: output, as: UTF8.self)
	}

	private static func nibble(_ character: UInt8) -> UInt8? {
		switch character {
		case UInt8(ascii: "0")...UInt8(ascii: "9"):
			character - UInt8(ascii: "0")
		case UInt8(ascii: "a")...UInt8(ascii: "f"):
			character - UInt8(ascii: "a") + 10
		case UInt8(ascii: "A")...UInt8(ascii: "F"):
			character - UInt8(ascii: "A") + 10
		default:
			nil
		}
	}
}

extension PresharedKey: Equatable {
	/// Constant-time comparison: every byte is examined whatever the contents.
	package static func == (lhs: PresharedKey, rhs: PresharedKey) -> Bool {
		var difference: UInt8 = 0
		for index in 0..<32 {
			difference |= lhs.bytes[index] ^ rhs.bytes[index]
		}
		return difference == 0
	}
}

extension PresharedKey: CustomStringConvertible, CustomDebugStringConvertible {
	package var description: String { "psk:[redacted]" }
	package var debugDescription: String { description }
}
