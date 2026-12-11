// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import CryptoPrimitives
package import Keys

/// DERP's purpose-specific NaCl box and typed handshake errors.
package enum NaClBox {
	package typealias Nonce = InlineArray<24, UInt8>

	package static func nonce() -> Nonce {
		SalsaBox.nonce()
	}

	package static func seal(
		_ message: Span<UInt8>,
		nonce: Nonce,
		peer: DerpServerPublicKey,
		key: borrowing NodePrivateKey
	) throws(HandshakeError) -> [UInt8] {
		do {
			let shared = try key.sharedSecretForNaCl(with: NodePublicKey(bytes: peer.copyBytes()))
			return shared.withBytes { SalsaBox.seal(message, sharedSecret: $0, nonce: nonce) }
		} catch {
			throw .encryptionFailed
		}
	}

	package static func open(
		_ ciphertext: Span<UInt8>,
		nonce: Nonce,
		peer: DerpServerPublicKey,
		key: borrowing NodePrivateKey
	) throws(HandshakeError) -> [UInt8] {
		let shared: SharedSecret
		do {
			shared = try key.sharedSecretForNaCl(with: NodePublicKey(bytes: peer.copyBytes()))
		} catch {
			throw .authenticationFailed
		}
		do {
			return try shared.withBytes { (secret: Span<UInt8>) throws(AEADError) -> [UInt8] in
				try SalsaBox.open(ciphertext, sharedSecret: secret, nonce: nonce)
			}
		} catch {
			throw .authenticationFailed
		}
	}
}
