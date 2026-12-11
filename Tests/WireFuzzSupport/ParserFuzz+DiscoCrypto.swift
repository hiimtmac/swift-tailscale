// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Compatibility
import Disco
import Keys

extension ParserFuzz {
	static func discoCrypto(_ bytes: Span<UInt8>) {
		// Public fixture keys only. Exercise both vector directions without storing
		// shared secret state or making any unauthenticated plaintext observable.
		for keyByte in [UInt8(1), 2] {
			let key = try! DiscoKeyPair(bytes: .init(repeating: keyByte))
			do {
				let plaintext = try CryptoBox.open(bytes, using: key.privateKey)
				precondition(plaintext.count >= 2)
				let header = try! Header(bytes)
				let parsed = try! Plaintext(plaintext.span)
				precondition(parsed.rawType == plaintext[0] && parsed.version == plaintext[1])
				var tampered = bytes.indices.map { bytes[$0] }
				tampered[62] ^= 1
				do {
					_ = try CryptoBox.open(tampered.span, using: key.privateKey)
					preconditionFailure("altered tag authenticated")
				} catch {
					precondition(error == .authenticationFailed)
				}
				let peer = try! DiscoKeyPair(bytes: .init(repeating: 3 - keyByte))
				let sealed = try! CryptoBox.seal(
					plaintext.span,
					to: peer.publicKey,
					using: key,
					nonce: header.nonce
				)
				let opened = try! CryptoBox.open(sealed.span, using: peer.privateKey)
				precondition(opened == plaintext)
			} catch {
				switch error {
				case .authenticationFailed: break
				case .wire(.tooShort): break  // Can also be an authenticated empty/one-byte body.
				default: preconditionFailure("unexpected authentication boundary error")
				}
			}
		}
	}
}
