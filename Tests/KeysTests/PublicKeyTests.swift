// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Behavioral coverage of ts_keys/src/macros.rs.

import Keys
import Testing

@Suite("Keys::public_storage")
struct PublicKeyTests {
	@Test("all_purposes_preserve_raw_bytes")
	func purposes() {
		let bytes = InlineArray<32, UInt8> { UInt8($0) }

		func check<Purpose>(_ key: PublicKey<Purpose>) {
			let view = key.bytes
			#expect(view.count == 32)
			for i in 0..<32 { #expect(view[i] == UInt8(i)) }
		}

		check(ChallengePublicKey(bytes: bytes))
		check(DerpServerPublicKey(bytes: bytes))
		check(DiscoPublicKey(bytes: bytes))
		check(MachinePublicKey(bytes: bytes))
		check(NetworkLockPublicKey(bytes: bytes))
		check(NodePublicKey(bytes: bytes))
	}

	@Test("lexicographic_order_and_hashing", arguments: 0..<32)
	func ordering(index: Int) {
		var bytes = InlineArray<32, UInt8>(repeating: 0)
		let zero = NodePublicKey(bytes: bytes)
		bytes[index] = 1
		let larger = NodePublicKey(bytes: bytes)
		#expect(zero < larger)
		#expect(larger > zero)
		#expect(zero != larger)
		#expect(Set([zero, zero.clone(), larger]).count == 2)
	}

	@Test("public_storage_is_exactly_32_bytes")
	func layout() {
		#expect(MemoryLayout<NodePublicKey>.size == 32)
		#expect(MemoryLayout<ChallengePublicKey>.size == 32)
	}
}
