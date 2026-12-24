// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Crypto
import PlatformFoundation
import Testing

@Suite("Keys::crypto_provider")
struct CryptoProviderTests {
	@Test("Raw imports preserve all 32 bytes, including unclamped and zero values")
	func rawRoundTrips() throws {
		let patterns: [Data] = [
			Data(repeating: 0, count: 32),
			Data(repeating: 255, count: 32),
			Data(0..<32),
			Self.decode(RFC7748.alicePrivate),
		]
		for bytes in patterns {
			let secret = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: bytes)
			let publicKey = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: bytes)
			#expect(secret.rawRepresentation == bytes)
			#expect(publicKey.rawRepresentation == bytes)
		}
	}

	// GHSA-rch3-xxjq-365j: through 5.1.1 the BoringSSL backend returned the all-zero
	// result. The NaCl boundary's defined fallback and the checked boundary's zero
	// scan in `PrivateKey` hold either way; this records the provider's contract.
	@Test("Native agreement with any of the fourteen low-order encodings throws (swift-crypto 5.1.2)")
	func lowOrderAgreementThrows() throws {
		let secret = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: Self.decode(RFC7748.alicePrivate))
		for hex in GoLowOrderPoints.hex {
			for highBit in [false, true] {
				var bytes = Self.decode(hex)
				if highBit { bytes[31] |= 0x80 }
				let peer = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: bytes)
				#expect(throws: (any Error).self) { try secret.sharedSecretFromKeyAgreement(with: peer) }
			}
		}
	}

	@Test("Wrong lengths are rejected", arguments: [0, 1, 31, 33, 64])
	func rejectLength(_ length: Int) {
		let data = Data(repeating: 0, count: length)
		#expect(throws: CryptoKitError.incorrectKeySize) {
			try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: data)
		}
		#expect(throws: CryptoKitError.incorrectKeySize) {
			try Curve25519.KeyAgreement.PublicKey(rawRepresentation: data)
		}
	}

	@Test("Native private rawRepresentation must not mutate the key")
	func nativeExportAliasing() throws {
		let fixture = Self.decode(RFC7748.alicePrivate)
		let key = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: fixture)
		let copy = key
		var exported = key.rawRepresentation
		exported[0] ^= 255
		#expect(exported[0] != fixture[0])
		#if os(Linux) || canImport(Darwin)
			// Independent provider gate; safe project exports passing cannot close it.
			// Apple CryptoKit reproduces it on macOS 26.6 and 27.2 and iOS 27.2 too. Evidence and removal criteria:
			// `Sources/Keys/Keys.docc/KeyOwnership.md`, "Retained dependency probe".
			withKnownIssue("Native export aliases private key storage on the tested toolchains") {
				#expect(key.rawRepresentation[0] == fixture[0])
			}
			withKnownIssue("Native export also aliases a native key copy on the tested toolchains") {
				#expect(copy.rawRepresentation[0] == fixture[0])
			}
		#else
			#expect(key.rawRepresentation[0] == fixture[0])
			#expect(copy.rawRepresentation[0] == fixture[0])
		#endif
	}

	@Test("RFC 8032 Ed25519 signs and verifies the empty message")
	func signingKey() throws {
		let seed = Self.decode(RFC8032.seed)
		let key = try Curve25519.Signing.PrivateKey(rawRepresentation: seed)
		#expect(key.rawRepresentation == seed)
		#expect(key.publicKey.rawRepresentation == Self.decode(RFC8032.publicKey))
		let signature = try key.signature(for: Data())
		#if canImport(Darwin)
			// CryptoKit signs with randomized (hedged) Ed25519 nonces, so only the
			// RFC signature's validity and fresh-signature verification are fixed.
			#expect(key.publicKey.isValidSignature(Self.decode(RFC8032.signature), for: Data()))
		#else
			#expect(signature == Self.decode(RFC8032.signature))
		#endif
		#expect(key.publicKey.isValidSignature(signature, for: Data()))
	}

	// Public RFC fixtures only; this is not production secret parsing or storage.
	private static func decode(_ hex: String) -> Data {
		var result = Data()
		var index = hex.startIndex
		while index != hex.endIndex {
			let end = hex.index(index, offsetBy: 2)
			result.append(UInt8(hex[index..<end], radix: 16)!)
			index = end
		}
		return result
	}
}
