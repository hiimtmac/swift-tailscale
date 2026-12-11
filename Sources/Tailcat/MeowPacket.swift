// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Keys

/// Tailcat's rendezvous messages, sent as raw DERP packets rather than disco
/// frames: the 4-byte magic `meow`, a type byte and the payload. The magic is
/// distinct from WireGuard message types (1-4) and disco's `TS💬`.
package enum MeowPacket: Sendable, Equatable {
	/// Client to server: the client's node and disco public keys.
	case ping(node: NodePublicKey, disco: DiscoPublicKey)
	/// Server to client acknowledgment ("meowed").
	case pong

	static let magic: [UInt8] = Array("meow".utf8)
	static let pingType: UInt8 = 0x01
	static let pongType: UInt8 = 0x02

	/// Whether a DERP payload starts with the meow magic, whatever follows.
	package static func hasMagic(_ packet: Span<UInt8>) -> Bool {
		packet.count >= 4 && (0..<4).allSatisfy { packet[$0] == magic[$0] }
	}

	/// Parses a ping (trailing bytes ignored; a zero disco key is rejected) or
	/// a pong (trailing bytes ignored). Returns nil for anything else.
	package init?(_ packet: Span<UInt8>) {
		guard Self.hasMagic(packet), packet.count >= 5 else {
			return nil
		}
		switch packet[4] {
		case Self.pongType:
			self = .pong
		case Self.pingType where packet.count >= 5 + 64:
			// Node key at bytes 5..<37, disco key at 37..<69.
			let node = InlineArray<32, UInt8> { packet[5 + $0] }
			let disco = InlineArray<32, UInt8> { packet[37 + $0] }
			guard disco.indices.contains(where: { disco[$0] != 0 }) else {
				return nil
			}
			self = .ping(node: NodePublicKey(bytes: node), disco: DiscoPublicKey(bytes: disco))
		default:
			return nil
		}
	}

	package var bytes: [UInt8] {
		switch self {
		case .ping(let node, let disco):
			var bytes = Self.magic + [Self.pingType]
			bytes.reserveCapacity(5 + 64)
			node.withBytes { key in bytes += (0..<32).map { key[$0] } }
			disco.withBytes { key in bytes += (0..<32).map { key[$0] } }
			return bytes
		case .pong:
			return Self.magic + [Self.pongType]
		}
	}
}
