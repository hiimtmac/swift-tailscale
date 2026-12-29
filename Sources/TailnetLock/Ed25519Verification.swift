// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Crypto
import PlatformFoundation

/// Ed25519 through swift-crypto. Go checks trusted-key signatures with the looser
/// ZIP215 rules, so a signature crafted to differ is rejected only here.
enum Ed25519Verification {
	static func verify(
		_ signature: [UInt8]?,
		digest: AUMHash,
		publicKey: [UInt8]
	) throws(TailnetLockError) {
		guard publicKey.count == 32 else { throw .invalidKeyLength }
		let key: Curve25519.Signing.PublicKey
		do {
			key = try Curve25519.Signing.PublicKey(rawRepresentation: publicKey)
		} catch {
			throw .invalidSignature
		}
		guard let signature, signature.count == 64,
			key.isValidSignature(signature, for: digest.bytes)
		else { throw .invalidSignature }
	}
}
