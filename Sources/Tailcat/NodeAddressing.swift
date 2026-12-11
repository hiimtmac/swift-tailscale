// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import BART
import Crypto
package import Keys

extension NodePublicKey {
	/// The node's in-tunnel IPv6 address: Tailscale's ULA prefix
	/// fd7a:115c:a1e0::/48 followed by the first 80 bits of the key.
	package var tailcatAddress: IPAddress {
		var bytes = InlineArray<16, UInt8>(repeating: 0)
		for (index, byte) in [0xfd, 0x7a, 0x11, 0x5c, 0xa1, 0xe0].enumerated() {
			bytes[index] = UInt8(byte)
		}
		for index in 0..<10 {
			bytes[6 + index] = self.bytes[index]
		}
		return .v6(bytes)
	}
}

extension NodePrivateKey {
	static let discoDerivationLabel = "github.com/tailscale/tailcat disco key v1"

	/// The node's path-discovery key, derived deterministically so a saved node
	/// key keeps its address. HMAC-SHA256 keyed by the node private key keeps
	/// the two public keys unlinkable: disco frames expose the disco key on the
	/// local network, while the node public key grants access to an open server.
	package borrowing func tailcatDiscoKey() -> DiscoPrivateKey {
		let mac = withBytes { raw -> HMAC<SHA256>.MAC in
			let key = SymmetricKey(data: (0..<raw.count).map { raw[$0] })
			return HMAC<SHA256>.authenticationCode(for: Array(Self.discoDerivationLabel.utf8), using: key)
		}
		var bytes = InlineArray<32, UInt8>(repeating: 0)
		for (index, byte) in mac.enumerated() {
			bytes[index] = byte
		}
		// Canonicalize the Curve25519 scalar, as Go's key.NewDisco does.
		bytes[0] &= 248
		bytes[31] &= 127
		bytes[31] |= 64
		do {
			return try DiscoPrivateKey(bytes: bytes)
		} catch {
			// Crypto accepts every 32-byte X25519 scalar.
			preconditionFailure("X25519 rejected a 32-byte scalar: \(error)")
		}
	}
}
