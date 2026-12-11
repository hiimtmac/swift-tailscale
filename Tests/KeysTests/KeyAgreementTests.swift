// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Keys
import Testing

@Suite("Keys::agreement")
struct KeyAgreementTests {
	@Test("RFC7748_section_6_1_shared_secret_in_both_directions")
	func agreement() throws {
		let alice = try NodePrivateKey(text: "privkey:" + RFC7748.alicePrivate)
		let bob = try NodePrivateKey(text: "privkey:" + RFC7748.bobPrivate)
		#expect(try bob.publicKey == NodePublicKey(text: "nodekey:" + RFC7748.bobPublic))
		let left = try alice.sharedSecret(with: bob.publicKey)
		let right = try bob.sharedSecret(with: alice.publicKey)
		let expected = try NodePublicKey(text: "nodekey:" + RFC7748.shared)
		left.withBytes { bytes in
			for i in 0..<32 { #expect(bytes[i] == expected.bytes[i]) }
			right.withBytes { other in for i in 0..<32 { #expect(other[i] == bytes[i]) } }
		}
		#expect(left.description == "SharedSecret([redacted])")
	}

	@Test("Go_controlbase_rejects_low_order_public_keys")
	func lowOrder() throws {
		let key = try MachinePrivateKey(text: "privkey:" + RFC7748.alicePrivate)
		for hex in GoLowOrderPoints.hex {
			let canonical = try MachinePublicKey(text: "mkey:" + hex)
			for highBit in [false, true] {
				var raw = canonical.copyBytes()
				if highBit { raw[31] |= 0x80 }
				do {
					_ = try key.sharedSecret(with: MachinePublicKey(bytes: raw))
					Issue.record("accepted a low-order point")
				} catch {
					#expect(error == .invalidPublicKey)
				}
			}
		}
	}

	@Test("RFC7748_masks_peer_high_bit_without_changing_identifier")
	func highBit() throws {
		let alice = try NodePrivateKey(text: "privkey:" + RFC7748.alicePrivate)
		let bob = try NodePublicKey(text: "nodekey:" + RFC7748.bobPublic)
		var raw = bob.copyBytes()
		raw[31] |= 0x80
		let peer = NodePublicKey(bytes: raw)
		let shared = try alice.sharedSecret(with: peer)
		let expected = try NodePublicKey(text: "nodekey:" + RFC7748.shared)
		shared.withBytes { bytes in for i in 0..<32 { #expect(bytes[i] == expected.bytes[i]) } }
		#expect(peer.bytes[31] == raw[31])
		#expect(peer != bob)
	}

	@Test("shared_secret_outlives_private_keys_and_supports_owned_callback_result")
	func lifetime() throws {
		func make() throws -> SharedSecret {
			let alice = try DiscoPrivateKey(text: "privkey:" + RFC7748.alicePrivate)
			let bob = try DiscoPublicKey(text: "discokey:" + RFC7748.bobPublic)
			return try alice.sharedSecret(with: bob)
		}

		struct Owned: ~Copyable { let byte: UInt8 }
		enum Failure: Error { case expected }
		let secret = try make()
		let owned = secret.withBytes { Owned(byte: $0[0]) }
		#expect(owned.byte == 0x4a)
		do {
			try secret.withBytes { _ throws(Failure) in throw .expected }
			Issue.record("callback error lost")
		} catch {
			#expect(error == .expected)
		}
	}
}
