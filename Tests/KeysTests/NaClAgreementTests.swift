// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Keys
import Testing

@Suite("NaCl agreement policy isolation")
struct NaClAgreementTests {
	@Test("all fourteen low-order encodings accept only at the NaCl boundary")
	func lowOrder() throws {
		let node = try NodePrivateKey(text: "privkey:" + RFC7748.alicePrivate)
		let disco = try DiscoPrivateKey(text: "privkey:" + RFC7748.alicePrivate)
		for hex in GoLowOrderPoints.hex {
			let canonical = try NodePublicKey(text: "nodekey:" + hex)
			for highBit in [false, true] {
				var bytes = canonical.copyBytes()
				if highBit { bytes[31] |= 0x80 }
				let peer = NodePublicKey(bytes: bytes)
				let shared = try node.sharedSecretForNaCl(with: peer)
				shared.withBytes { result in
					#expect(result.count == 32)
					for i in 0..<32 { #expect(result[i] == 0) }
				}
				let discoPeer = DiscoPublicKey(bytes: bytes)
				let discoShared = try disco.sharedSecretForNaCl(with: discoPeer)
				discoShared.withBytes { result in
					for i in 0..<32 { #expect(result[i] == 0) }
				}
				#expect(throws: KeyAgreementError.invalidPublicKey) {
					_ = try node.sharedSecret(with: peer)
				}
				#expect(throws: KeyAgreementError.invalidPublicKey) {
					_ = try disco.sharedSecret(with: discoPeer)
				}
			}
		}
	}

	@Test("Only the fourteen low-order encodings select the defined all-zero result")
	func lowOrderPredicate() throws {
		var encodings = 0
		for hex in GoLowOrderPoints.hex {
			let canonical = try NodePublicKey(text: "nodekey:" + hex)
			for highBit in [false, true] {
				var bytes = canonical.copyBytes()
				if highBit { bytes[31] |= 0x80 }
				#expect(NodePublicKey(bytes: bytes).isLowOrderX25519)
				encodings += 1
			}
		}
		#expect(encodings == 14)
		let ordinary = try NodePublicKey(text: "nodekey:" + RFC7748.bobPublic)
		#expect(!ordinary.isLowOrderX25519)
		// Neighbors of low-order encodings are ordinary points.
		for hex in GoLowOrderPoints.hex {
			var bytes = try NodePublicKey(text: "nodekey:" + hex).copyBytes()
			bytes[15] ^= 0x01
			#expect(!NodePublicKey(bytes: bytes).isLowOrderX25519)
		}
	}

	@Test("ordinary agreement agrees with RFC 7748 and checked agreement")
	func ordinary() throws {
		let alice = try NodePrivateKey(text: "privkey:" + RFC7748.alicePrivate)
		let bob = try NodePublicKey(text: "nodekey:" + RFC7748.bobPublic)
		let expected = try NodePublicKey(text: "nodekey:" + RFC7748.shared)
		let shared = try alice.sharedSecretForNaCl(with: bob)
		shared.withBytes { bytes in
			for i in 0..<32 { #expect(bytes[i] == expected.bytes[i]) }
		}
	}
}
