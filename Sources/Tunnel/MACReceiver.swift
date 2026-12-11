// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import CryptoPrimitives
package import Keys

/// Verifies MAC1. tailscale-rs also rejects any nonzero MAC2; this endpoint
/// issues cookies under load (`HandshakeGuard`, reference difference W8), after
/// which peers send a MAC2 for two minutes, so MAC2 is checked only by the
/// guard while under load and is otherwise ignored, as in wireguard-go.
package struct MACReceiver: Sendable {
	private let key: InlineArray<32, UInt8>

	package init(localKey: NodePublicKey) {
		key = localKey.cookieKey(label: mac1Label)
	}

	package func verifyMACs(_ packet: Span<UInt8>) -> Bool {
		guard packet.count >= 32 else { return false }
		let offset = packet.count - 32
		return Blake2s128MAC.verify(
			packet.extracting(offset..<(offset + 16)),
			message: packet.extracting(..<offset),
			key: key.span
		)
	}
}

// ASCII "mac1----" and "cookie--", WireGuard's MAC1 and cookie key labels.
let mac1Label: InlineArray<8, UInt8> = [109, 97, 99, 49, 45, 45, 45, 45]
let cookieLabel: InlineArray<8, UInt8> = [99, 111, 111, 107, 105, 101, 45, 45]

extension NodePublicKey {
	func cookieKey(label: InlineArray<8, UInt8>) -> InlineArray<32, UInt8> {
		var hash = Blake2s256()
		hash.update(label.span)
		hash.update(copyBytes().span)
		return hash.finalize()
	}
}
