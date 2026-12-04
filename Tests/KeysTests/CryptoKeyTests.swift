// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Keys
import Testing

@Suite("Keys::crypto_storage")
struct CryptoKeyTests {
	@Test("RFC7748_public_derivation_preserves_unclamped_private_bytes")
	func x25519() throws {
		let raw: InlineArray<32, UInt8> = CryptoKeyTests.bytes(RFC7748.alicePrivate)
		let expected: InlineArray<32, UInt8> = CryptoKeyTests.bytes(RFC7748.alicePublic)
		let node = try NodePrivateKey(bytes: raw)
		let machine = try MachinePrivateKey(bytes: raw)
		let disco = try DiscoPrivateKey(bytes: raw)
		#expect(node.publicKey == NodePublicKey(bytes: expected))
		#expect(machine.publicKey == MachinePublicKey(bytes: expected))
		#expect(disco.publicKey == DiscoPublicKey(bytes: expected))
		node.withBytes { for i in 0..<32 { #expect($0[i] == raw[i]) } }
	}

	@Test("explicit_mutable_export_cannot_change_key_clone_or_cached_public_key")
	func exportIsolation() throws {
		let raw: InlineArray<32, UInt8> = CryptoKeyTests.bytes(RFC7748.alicePrivate)
		let key = try NodePrivateKey(bytes: raw)
		let clone = key.clone()
		let export = key.export()
		let before = key.publicKey
		var output = export.copyBytes()
		for i in 0..<32 { output[i] ^= 255 }
		key.withBytes { for i in 0..<32 { #expect($0[i] == raw[i]) } }
		clone.withBytes { for i in 0..<32 { #expect($0[i] == raw[i]) } }
		export.withBytes { for i in 0..<32 { #expect($0[i] == raw[i]) } }
		#expect(key.publicKey == before)
		let unequal = output[0] != raw[0]
		#expect(unequal)
	}

	@Test("network_lock_uses_Ed25519_seed_and_Go_64_byte_export")
	func networkLock() throws {
		let seed: InlineArray<32, UInt8> = CryptoKeyTests.bytes(RFC8032.seed)
		let publicBytes: InlineArray<32, UInt8> = CryptoKeyTests.bytes(RFC8032.publicKey)
		let key = try NetworkLockPrivateKey(seed: seed)
		#expect(key.publicKey == NetworkLockPublicKey(bytes: publicBytes))
		let export = key.export()
		let raw = export.copyBytes()
		for i in 0..<32 {
			#expect(raw[i] == seed[i])
			#expect(raw[32 + i] == publicBytes[i])
		}
		let restored = try NetworkLockPrivateKey(bytes: raw)
		let equal = restored == key
		#expect(equal)
	}

	@Test("Go_network_lock_import_preserves_noncanonical_and_zero_representations")
	func noncanonicalNetworkLock() throws {
		// Go NLPrivate.UnmarshalText accepts any 64 bytes; Public returns the last 32.
		for fill in [UInt8(0), 165, 255] {
			let raw = InlineArray<64, UInt8>(repeating: fill)
			let key = try NetworkLockPrivateKey(bytes: raw)
			let export = key.export()
			let clone = export.importKey()
			#expect(key.publicKey == NetworkLockPublicKey(bytes: InlineArray(repeating: fill)))
			key.withBytes {
				#expect($0.count == 64)
				for i in 0..<64 { #expect($0[i] == fill) }
			}
			var copied = export.copyBytes()
			copied[0] ^= 255
			copied[63] ^= 255
			let unchanged = clone == key
			#expect(unchanged)
			clone.withBytes { #expect($0[0] == fill && $0[63] == fill) }
		}
	}

	@Test("network_lock_matches_pinned_Go_exports_and_public_keys")
	func goParity() throws {
		for fixture in GoNetworkLock.cases {
			let raw: InlineArray<64, UInt8> = CryptoKeyTests.bytes(fixture.privateHex)
			let expected: InlineArray<32, UInt8> = CryptoKeyTests.bytes(fixture.publicHex)
			let key = try NetworkLockPrivateKey(bytes: raw)
			#expect(key.publicKey == NetworkLockPublicKey(bytes: expected))
			let exported = key.export().copyBytes()
			for i in 0..<64 { #expect(exported[i] == raw[i]) }
		}
	}

	@Test("native_random_generation_exports_reimportable_keys")
	func generation() throws {
		let node = NodePrivateKey()
		let nodeExport = node.export()
		let restored = try NodePrivateKey(bytes: nodeExport.copyBytes())
		#expect(node.publicKey == restored.publicKey)
		let lock = NetworkLockPrivateKey()
		let lockExport = lock.export()
		let restoredLock = try NetworkLockPrivateKey(bytes: lockExport.copyBytes())
		#expect(lock.publicKey == restoredLock.publicKey)
	}
}

extension CryptoKeyTests {
	fileprivate static func bytes<let count: Int>(_ hex: String) -> InlineArray<count, UInt8> {
		precondition(hex.utf8.count == count * 2)
		return InlineArray { index in
			let start = hex.index(hex.startIndex, offsetBy: index * 2)
			return UInt8(hex[start..<hex.index(start, offsetBy: 2)], radix: 16)!
		}
	}
}
