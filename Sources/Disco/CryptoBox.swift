// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Compatibility

import CryptoPrimitives
package import Keys

/// Native X25519/XSalsa20-Poly1305 for the Disco wrapper. No peer registry,
/// transaction matching or replay policy is implied by authenticating a box.
package enum CryptoBox {
	package typealias Nonce = InlineArray<24, UInt8>

	/// Every ordinary send generates a fresh random 192-bit nonce.
	package static func seal(
		_ plaintext: Span<UInt8>,
		to peer: DiscoPublicKey,
		using key: borrowing DiscoKeyPair
	) throws(CryptoError) -> UniqueArray<UInt8> {
		try seal(plaintext, to: peer, using: key, nonce: SalsaBox.nonce())
	}

	/// Explicit nonce for reference vectors and callers that guarantee uniqueness.
	/// Never reuse a nonce with the same pair of keys in production.
	package static func seal(
		_ plaintext: Span<UInt8>,
		to peer: DiscoPublicKey,
		using key: borrowing DiscoKeyPair,
		nonce: Nonce
	) throws(CryptoError) -> UniqueArray<UInt8> {
		guard plaintext.count >= 2 else { throw .wire(.tooShort) }
		let shared: SharedSecret
		do {
			shared = try key.privateKey.sharedSecretForNaCl(with: peer)
		} catch {
			throw .encryptionFailed
		}
		return try seal(plaintext, sender: key.publicKey, secret: shared, nonce: nonce)
	}

	/// As ``seal(_:to:using:)``, reusing the agreement held by `key` (DX3).
	package static func seal(
		_ plaintext: Span<UInt8>,
		with key: borrowing SharedKey
	) throws(CryptoError) -> UniqueArray<UInt8> {
		try seal(plaintext, with: key, nonce: SalsaBox.nonce())
	}

	/// Explicit nonce for reference vectors; the same rule as the uncached form.
	package static func seal(
		_ plaintext: Span<UInt8>,
		with key: borrowing SharedKey,
		nonce: Nonce
	) throws(CryptoError) -> UniqueArray<UInt8> {
		try seal(plaintext, sender: key.sender, secret: key.secret, nonce: nonce)
	}

	/// Only authenticated bytes leave this function. The returned array is the
	/// cipher output itself; Plaintext lends bounded views into that owned storage.
	/// Body parsing and matching the sender to a known peer remain caller duties.
	package static func open(
		_ bytes: Span<UInt8>,
		using key: borrowing DiscoPrivateKey
	) throws(CryptoError) -> [UInt8] {
		let header = try header(of: bytes)
		let shared: SharedSecret
		do {
			shared = try key.sharedSecretForNaCl(with: header.senderPublicKey)
		} catch {
			throw .authenticationFailed
		}
		return try open(bytes, nonce: header.nonce, secret: shared)
	}

	/// Opens a box from `key.peer` without a new agreement (DX3). A packet naming
	/// any other sender is rejected before cipher work, like a forgery, so a key
	/// cached for one peer never opens another's box.
	package static func open(
		_ bytes: Span<UInt8>,
		with key: borrowing SharedKey
	) throws(CryptoError) -> [UInt8] {
		let header = try header(of: bytes)
		guard header.senderPublicKey == key.peer else { throw .authenticationFailed }
		return try open(bytes, nonce: header.nonce, secret: key.secret)
	}

	private static func header(of bytes: Span<UInt8>) throws(CryptoError) -> Header {
		do { return try Packet(bytes).header } catch {
			throw .wire(error)
		}
	}

	private static func seal(
		_ plaintext: Span<UInt8>,
		sender: DiscoPublicKey,
		secret: borrowing SharedSecret,
		nonce: Nonce
	) throws(CryptoError) -> UniqueArray<UInt8> {
		guard plaintext.count >= 2 else { throw .wire(.tooShort) }
		let (size, overflow) = plaintext.count.addingReportingOverflow(Packet.minimumByteCount)
		guard !overflow else { throw .wire(.sizeOverflow) }
		let sealed = secret.withBytes { SalsaBox.seal(plaintext, sharedSecret: $0, nonce: nonce) }
		var packet = UniqueArray<UInt8>(capacity: size)
		do {
			try packet.edit { output throws(WireError) in
				try Packet.write(
					header: Header(senderPublicKey: sender, nonce: nonce),
					sealedBody: sealed.span,
					to: &output
				)
			}
		} catch {
			throw .wire(error)
		}
		return packet
	}

	private static func open(
		_ bytes: Span<UInt8>,
		nonce: Nonce,
		secret: borrowing SharedSecret
	) throws(CryptoError) -> [UInt8] {
		let sealed = bytes.extracting(Header.byteCount...)
		// Keep cipher errors inside the native byte-borrowing closure. Passing a
		// failure through Crypto's untyped bridge needlessly boxes that error.
		let opened = secret.withBytes {
			try? SalsaBox.open(sealed, sharedSecret: $0, nonce: nonce)
		}
		guard let plaintext = opened else { throw .authenticationFailed }
		guard plaintext.count >= 2 else { throw .wire(.tooShort) }
		return plaintext
	}
}
