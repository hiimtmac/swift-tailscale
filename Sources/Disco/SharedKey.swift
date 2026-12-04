// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Keys

/// The X25519 agreement between the local Disco key and one peer's, computed
/// once and reused for every box exchanged with that peer. Go caches the
/// equivalent `key.DiscoShared` per peer Disco key; Rust derives it for every
/// packet (reference difference DX3).
///
/// The agreement stays in the noncopyable `SharedSecret`, whose final owner
/// erases Crypto's backing on Linux. This value cannot be copied, and its
/// secret cannot be read outside this module; destroying it is the only way
/// to release it.
package struct SharedKey: ~Copyable, Sendable {
	/// The only sender whose boxes this key opens, and the recipient it seals to.
	package let peer: DiscoPublicKey
	/// The local public key written into every sealed header.
	package let sender: DiscoPublicKey
	let secret: SharedSecret

	/// Accepts low-order peers, as the uncached boxes do (C2).
	package init(
		peer: DiscoPublicKey,
		using key: borrowing DiscoKeyPair
	) throws(KeyAgreementError) {
		self.peer = peer
		sender = key.publicKey
		secret = try key.privateKey.sharedSecretForNaCl(with: peer)
	}
}
