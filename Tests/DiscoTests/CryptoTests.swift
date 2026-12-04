// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// New authentication boundary tests. All fixed keys are public test material.
import Compatibility
import Disco
import Keys
import Testing

@Suite("Disco authenticated wrapper")
struct DiscoCryptoTests {
	@Test("fresh nonces, both directions, padding and borrowed storage")
	func roundTrips() throws {
		let alice = try DiscoKeyPair(bytes: .init(repeating: 1))
		let bob = try DiscoKeyPair(bytes: .init(repeating: 2))
		var nonces: Set<[UInt8]> = []
		for size in [0, 1, 31, 1200] {
			let message = [1, 0] + [UInt8](repeating: 7, count: 44 + size)
			let encrypted = try CryptoBox.seal(message.span, to: bob.publicKey, using: alice)
			let header = try Header(encrypted.span)
			#expect(nonces.insert(discoArray(header.nonce.span)).inserted)
			#expect(header.senderPublicKey == alice.publicKey)
			let opened = try CryptoBox.open(encrypted.span, using: bob.privateKey)
			#expect(opened == message)
			#expect(try Plaintext(opened.span).ping().padding.count == size)
			let reply = try CryptoBox.seal(opened.span, to: alice.publicKey, using: bob)
			#expect(try CryptoBox.open(reply.span, using: alice.privateKey) == message)
			// Opening leaves the caller's encrypted packet unchanged and reusable.
			#expect(try CryptoBox.open(encrypted.span, using: bob.privateKey) == message)
		}
	}

	@Test("every wrapper byte corrupted, every truncation, extensions and wrong recipient reject")
	func rejectTampering() throws {
		let alice = try DiscoKeyPair(bytes: .init(repeating: 1))
		let bob = try DiscoKeyPair(bytes: .init(repeating: 2))
		let wrong = try DiscoPrivateKey(bytes: .init(repeating: 3))
		let message = [UInt8]([1, 0]) + [UInt8](repeating: 7, count: 76)
		let encrypted = try CryptoBox.seal(message.span, to: bob.publicKey, using: alice)
		let original = discoArray(encrypted.span)
		for i in original.indices {
			var altered = original
			altered[i] ^= 1
			let expected: CryptoError = i < 6 ? .wire(.wrongMagic) : .authenticationFailed
			#expect(throws: expected) { try CryptoBox.open(altered.span, using: bob.privateKey) }
		}
		for length in 0..<original.count {
			let truncated = Array(original.prefix(length))
			let expected: CryptoError =
				length < Packet.minimumByteCount ? .wire(.tooShort) : .authenticationFailed
			#expect(throws: expected) { try CryptoBox.open(truncated.span, using: bob.privateKey) }
		}
		let extended = original + [0]
		#expect(throws: CryptoError.authenticationFailed) {
			try CryptoBox.open(extended.span, using: bob.privateKey)
		}
		#expect(throws: CryptoError.authenticationFailed) {
			try CryptoBox.open(original.span, using: wrong)
		}
		#expect(try CryptoBox.open(original.span, using: bob.privateKey) == message)
	}

	@Test("authentication precedes Go-compatible body validation")
	func bodyPolicy() throws {
		let alice = try DiscoKeyPair(bytes: .init(repeating: 1))
		let bob = try DiscoKeyPair(bytes: .init(repeating: 2))
		for version in [UInt8(0), 1, 255] {
			let ping = [UInt8(1), version] + [UInt8](repeating: 7, count: 12)
			let sealedPing = try CryptoBox.seal(ping.span, to: bob.publicKey, using: alice)
			let openedPing = try CryptoBox.open(sealedPing.span, using: bob.privateKey)
			#expect(try Plaintext(openedPing.span).ping().nodeKey == .init(bytes: .init(repeating: 0)))
			let pong = [UInt8(2), version] + [UInt8](repeating: 7, count: 35)
			let sealedPong = try CryptoBox.seal(pong.span, to: bob.publicKey, using: alice)
			let openedPong = try CryptoBox.open(sealedPong.span, using: bob.privateKey)
			#expect(try Plaintext(openedPong.span).pong().source.port == 0x0707)
			let cmm = [UInt8(3), version] + [UInt8](repeating: 7, count: 19)
			let sealedCMM = try CryptoBox.seal(cmm.span, to: bob.publicKey, using: alice)
			let openedCMM = try CryptoBox.open(sealedCMM.span, using: bob.privateKey)
			#expect(try Plaintext(openedCMM.span).callMeMaybe().count == 0)
		}
		let malformed: [UInt8] = [1, 0, 7]
		let sealed = try CryptoBox.seal(malformed.span, to: bob.publicKey, using: alice)
		let opened = try CryptoBox.open(sealed.span, using: bob.privateKey)
		#expect(opened == malformed)
		#expect(throws: WireError.tooShort) { _ = try Plaintext(opened.span).ping() }
	}
}

extension DiscoCryptoTests {
	@Test("a precomputed shared key seals byte-identical boxes and opens only its own peer's (DX3)")
	func sharedKey() throws {
		let alice = try DiscoKeyPair(bytes: .init(repeating: 1))
		let bob = try DiscoKeyPair(bytes: .init(repeating: 2))
		let carol = try DiscoKeyPair(bytes: .init(repeating: 3))
		let message = [UInt8]([1, 0]) + [UInt8](repeating: 7, count: 44)
		let nonce = CryptoBox.Nonce(repeating: 8)
		let toBob = try SharedKey(peer: bob.publicKey, using: alice)
		#expect(toBob.peer == bob.publicKey)
		#expect(toBob.sender == alice.publicKey)
		let cached = try CryptoBox.seal(message.span, with: toBob, nonce: nonce)
		let direct = try CryptoBox.seal(message.span, to: bob.publicKey, using: alice, nonce: nonce)
		#expect(discoArray(cached.span) == discoArray(direct.span))
		let fresh = try CryptoBox.seal(message.span, with: toBob)
		#expect(try CryptoBox.open(fresh.span, using: bob.privateKey) == message)
		let fromAlice = try SharedKey(peer: alice.publicKey, using: bob)
		#expect(try CryptoBox.open(direct.span, with: fromAlice) == message)
		#expect(try CryptoBox.open(cached.span, using: bob.privateKey) == message)
		// A genuine box for bob from another sender is refused before cipher work.
		let fromCarol = try CryptoBox.seal(message.span, to: bob.publicKey, using: carol)
		#expect(throws: CryptoError.authenticationFailed) {
			try CryptoBox.open(fromCarol.span, with: fromAlice)
		}
		// Carol's box naming alice as its sender is a forgery under either path.
		var forged = discoArray(fromCarol.span)
		forged.replaceSubrange(6..<38, with: discoArray(alice.publicKey.bytes))
		#expect(throws: CryptoError.authenticationFailed) { try CryptoBox.open(forged.span, with: fromAlice) }
		// Every corrupted byte and truncation fails exactly as the uncached open does.
		let original = discoArray(direct.span)
		for i in original.indices {
			var altered = original
			altered[i] ^= 1
			let expected: CryptoError = i < 6 ? .wire(.wrongMagic) : .authenticationFailed
			#expect(throws: expected) { try CryptoBox.open(altered.span, with: fromAlice) }
		}
		for length in 0..<original.count {
			let truncated = Array(original.prefix(length))
			let expected: CryptoError =
				length < Packet.minimumByteCount ? .wire(.tooShort) : .authenticationFailed
			#expect(throws: expected) { try CryptoBox.open(truncated.span, with: fromAlice) }
		}
		let tiny: [UInt8] = [1]
		#expect(throws: CryptoError.wire(.tooShort)) { try CryptoBox.seal(tiny.span, with: toBob) }
	}
}
