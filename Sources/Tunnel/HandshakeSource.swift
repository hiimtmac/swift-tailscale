// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Under-load handshake defenses after wireguard-go device/{cookie,ratelimiter}.go (W8).
package import Keys

/// The underlay sender of a received batch: a UDP address and port, or a DERP
/// sender's node key. wireguard-go binds cookies to the address and port
/// (`DstToBytes`) and rate-limits by address (`DstIP`); a relay sender is one
/// identity. Callers group batches by sender, so one source covers a batch.
package struct HandshakeSource: Hashable, Sendable {
	private enum Kind: UInt8 {
		case unspecified, address, relay
	}

	private let kind: Kind
	private let word0: UInt64
	private let word1: UInt64
	private let word2: UInt64
	private let word3: UInt64
	private let port: UInt16

	private init(
		kind: Kind,
		bytes: InlineArray<32, UInt8>,
		port: UInt16
	) {
		func word(_ index: Int) -> UInt64 {
			var value: UInt64 = 0
			for offset in (8 * index)..<(8 * index + 8) { value = value << 8 | UInt64(bytes[offset]) }
			return value
		}
		self.init(kind: kind, word0: word(0), word1: word(1), word2: word(2), word3: word(3), port: port)
	}

	/// A sender the caller cannot name. All such senders share one cookie
	/// binding and one rate limit while the endpoint is under load.
	package static let unspecified = HandshakeSource(kind: .unspecified, bytes: InlineArray(repeating: 0), port: 0)

	/// A UDP sender; IPv4 addresses use their IPv4-mapped IPv6 form.
	package init(
		addressV6: InlineArray<16, UInt8>,
		port: UInt16
	) {
		self.init(kind: .address, bytes: InlineArray { $0 < 16 ? addressV6[$0] : 0 }, port: port)
	}

	/// A DERP sender, identified by the relay-authenticated node key.
	package init(relay key: NodePublicKey) {
		self.init(kind: .relay, bytes: key.copyBytes(), port: 0)
	}

	/// The rate-limit identity: every port of one address shares a budget.
	var host: HandshakeSource {
		HandshakeSource(kind: kind, word0: word0, word1: word1, word2: word2, word3: word3, port: 0)
	}

	/// The bytes a cookie authenticates.
	var cookieBytes: InlineArray<35, UInt8> {
		InlineArray { index in
			switch index {
			case 0: return kind.rawValue
			case 33: return UInt8(port >> 8)
			case 34: return UInt8(truncatingIfNeeded: port)
			default:
				let offset = index - 1
				let word =
					switch offset / 8 {
					case 0: word0
					case 1: word1
					case 2: word2
					default: word3
					}
				return UInt8(truncatingIfNeeded: word >> (56 - 8 * (offset % 8)))
			}
		}
	}

	private init(
		kind: Kind,
		word0: UInt64,
		word1: UInt64,
		word2: UInt64,
		word3: UInt64,
		port: UInt16
	) {
		self.kind = kind
		self.word0 = word0
		self.word1 = word1
		self.word2 = word2
		self.word3 = word3
		self.port = port
	}
}

/// Underlay addresses the endpoint's under-load defenses can name.
package protocol HandshakeSourceConvertible {
	var handshakeSource: HandshakeSource { get }
}

extension NodePublicKey: HandshakeSourceConvertible {
	package var handshakeSource: HandshakeSource { HandshakeSource(relay: self) }
}
