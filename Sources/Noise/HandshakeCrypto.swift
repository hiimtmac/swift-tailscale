// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import CryptoPrimitives
package import Keys

// Translate the two primitive error types without erasing the handshake's
// typed-throws contract. No cryptographic operations are implemented here.
extension State {
	consuming func handshakeDH<Purpose: KeyAgreementPurpose>(
		_ key: borrowing PrivateKey<Purpose>,
		_ peer: PublicKey<Purpose>
	) throws(HandshakeError) -> StateWithAead {
		do { return try mixDH(privateKey: key, publicKey: peer) } catch {
			throw .invalidPublicKey
		}
	}
}

extension PrivateKey {
	/// The static-static agreement an IK initiation mixes after the identity.
	/// It depends only on the two static keys, so a caller may compute it once
	/// per peer and pass it to every later handshake, as wireguard-go's
	/// `precomputedStaticStatic` does. A low-order peer key is rejected here.
	package func handshakeSecret(with peer: PublicKey<Purpose>) throws(HandshakeError) -> SharedSecret {
		do { return try sharedSecret(with: peer) } catch {
			throw .invalidPublicKey
		}
	}
}

extension StateWithAead {
	consuming func handshakeDH<Purpose: KeyAgreementPurpose>(
		_ key: borrowing PrivateKey<Purpose>,
		_ peer: PublicKey<Purpose>
	) throws(HandshakeError) -> StateWithAead {
		do { return try mixDH(privateKey: key, publicKey: peer) } catch {
			throw .invalidPublicKey
		}
	}

	consuming func handshakeSeal(
		_ message: inout MutableSpan<UInt8>,
		tag: inout InlineArray<16, UInt8>
	) throws(HandshakeError) -> State {
		do { return try seal(inPlace: &message, tag: &tag) } catch {
			throw .encryptionFailed
		}
	}

	consuming func handshakeOpen(
		_ message: inout MutableSpan<UInt8>,
		tag: InlineArray<16, UInt8>
	) throws(HandshakeError) -> State {
		do { return try open(inPlace: &message, tag: tag) } catch {
			throw .authenticationFailed
		}
	}
}

extension StateWithAead {
	consuming func handshakeSealKeepingKey(
		_ message: inout MutableSpan<UInt8>,
		tag: inout InlineArray<16, UInt8>
	) throws(HandshakeError) -> StateWithSecondNonce {
		do { return try sealKeepingKey(inPlace: &message, tag: &tag) } catch {
			throw .encryptionFailed
		}
	}

	consuming func handshakeOpenKeepingKey(
		_ message: inout MutableSpan<UInt8>,
		tag: InlineArray<16, UInt8>
	) throws(HandshakeError) -> StateWithSecondNonce {
		do { return try openKeepingKey(inPlace: &message, tag: tag) } catch {
			throw .authenticationFailed
		}
	}
}

extension StateWithSecondNonce {
	consuming func handshakeSeal(
		_ message: inout MutableSpan<UInt8>,
		tag: inout InlineArray<16, UInt8>
	) throws(HandshakeError) -> State {
		do { return try seal(inPlace: &message, tag: &tag) } catch {
			throw .encryptionFailed
		}
	}

	consuming func handshakeOpen(
		_ message: inout MutableSpan<UInt8>,
		tag: InlineArray<16, UInt8>
	) throws(HandshakeError) -> State {
		do { return try open(inPlace: &message, tag: tag) } catch {
			throw .authenticationFailed
		}
	}
}
