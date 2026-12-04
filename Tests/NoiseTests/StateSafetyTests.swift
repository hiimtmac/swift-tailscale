// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import CryptoPrimitives
import Keys
import Testing

@testable import Noise

@Suite("Noise state safety")
struct StateSafetyTests {
	@Test("Gathered hashing, short protocol names, and independent clone snapshots")
	func hashing() {
		// ts_noise always hashes, even the empty/short names that a general Noise
		// implementation would zero-pad. The supported IK names are both >32 bytes.
		for count in [0, 1, 31, 32, 33, 128] {
			let name = (0..<count).map { UInt8($0) }
			var state = State(protocolName: name.span)
			let initial = Blake2s256.hash(name.span)
			#expect(state.withHash { noiseHex($0) } == noiseHex(initial.span))
			var branch = state.clone()
			let left: [UInt8] = [1, 2, 3]
			let right: [UInt8] = [4, 5]
			let together = left + right
			state.mixHash(left.span, right.span)
			branch.mixHash(together.span)
			#expect(state.withHash { noiseHex($0) } == branch.withHash { noiseHex($0) })
			let snapshot = branch.withHash { noiseHex($0) }
			state.mixHash(Span())
			#expect(state.withHash { noiseHex($0) } != snapshot)
			#expect(branch.withHash { noiseHex($0) } == snapshot)
		}
	}

	@Test(
		"Failed authentication consumes the attempt and preserves ciphertext",
		arguments: [0, 1, 32, 129]
	)
	func authenticationFailure(count: Int) throws {
		let local = try NodePrivateKey.testKey(0)
		let peer = try NodePrivateKey.testKey(64)
		let name = Array("Noise_IK_25519_ChaChaPoly_BLAKE2s".utf8)
		let start = State(protocolName: name.span)
		let plaintext = (0..<count).map { UInt8(truncatingIfNeeded: $0 * 17) }
		var ciphertext = plaintext
		var tag = InlineArray<16, UInt8>(repeating: 0)
		let sealed = try { () throws -> State in
			var message = ciphertext.mutableSpan
			return try start.clone().mixDH(privateKey: local, publicKey: peer.publicKey)
				.seal(inPlace: &message, tag: &tag)
		}()
		// Each attempt owns a fresh retry branch, never a reused keyed state.
		for position in 0..<(count + 16 + 2) {
			var candidate = ciphertext
			var candidateTag = tag
			var attempt = start.clone()
			if position < count {
				candidate[position] ^= 1
			} else if position < count + 16 {
				candidateTag[position - count] ^= 1
			} else {
				attempt.mixHash([UInt8(position - count)].span)
			}
			let before = candidate
			let keyed = try attempt.mixDH(privateKey: peer, publicKey: local.publicKey)
			do {
				var message = candidate.mutableSpan
				_ = try keyed.open(inPlace: &message, tag: candidateTag)
				Issue.record("accepted corrupted ciphertext, tag, or transcript")
			} catch {
				#expect(error == .authenticationFailed)
			}
			#expect(candidate == before)
		}
		// Failure of a cloned attempt leaves the retained retry state useful.
		var message = ciphertext.mutableSpan
		let opened = try start.mixDH(privateKey: peer, publicKey: local.publicKey)
			.open(inPlace: &message, tag: tag)
		#expect(ciphertext == plaintext)
		#expect(opened.withHash { noiseHex($0) } == sealed.withHash { noiseHex($0) })
	}

	@Test("Low-order peers are rejected in both unkeyed and keyed states")
	func lowOrder() throws {
		let local = try NodePrivateKey.testKey(0)
		let peer = try NodePrivateKey.testKey(64)
		let invalid = NodePublicKey(bytes: InlineArray(repeating: 0))
		let start = State(protocolName: Span())
		do {
			_ = try start.clone().mixDH(privateKey: local, publicKey: invalid)
			Issue.record("accepted all-zero agreement")
		} catch {
			#expect(error == .invalidPublicKey)
		}
		do {
			_ = try start.mixDH(privateKey: local, publicKey: peer.publicKey)
				.mixDH(privateKey: local, publicKey: invalid)
			Issue.record("accepted all-zero agreement after an earlier DH")
		} catch {
			#expect(error == .invalidPublicKey)
		}
	}

	@Test("Seal and open touch only the caller's selected message slice")
	func slices() throws {
		let local = try NodePrivateKey.testKey(0)
		let peer = try NodePrivateKey.testKey(64)
		let state = State(protocolName: Span())
		let original: InlineArray<40, UInt8> = InlineArray { UInt8($0) }
		var buffer = original
		var tag = InlineArray<16, UInt8>(repeating: 0)
		do {
			var all = buffer.mutableSpan
			var payload = all._mutatingExtracting(4..<36)
			_ = try state.clone().mixDH(privateKey: local, publicKey: peer.publicKey)
				.seal(inPlace: &payload, tag: &tag)
		}
		#expect(noiseArray(buffer.span.extracting(..<4)) == [0, 1, 2, 3])
		#expect(noiseArray(buffer.span.extracting(36...)) == [36, 37, 38, 39])
		do {
			var all = buffer.mutableSpan
			var payload = all._mutatingExtracting(4..<36)
			_ = try state.mixDH(privateKey: peer, publicKey: local.publicKey)
				.open(inPlace: &payload, tag: tag)
		}
		#expect(noiseArray(buffer.span) == noiseArray(original.span))
	}

	@Test("Native state snapshots survive destruction of their original owner")
	func snapshotLifetime() throws {
		func snapshot() -> State {
			var original = State(protocolName: Span())
			original.mixHash([1, 2, 3].span)
			return original.clone()
		}

		let state = snapshot()
		#expect(state.description == "State([redacted])")
		let local = try NodePrivateKey.testKey(0)
		let peer = try NodePrivateKey.testKey(64)
		let keyed = try state.mixDH(privateKey: local, publicKey: peer.publicKey)
		#expect(keyed.description == "StateWithAead([redacted])")
		var empty = MutableSpan<UInt8>()
		var tag = InlineArray<16, UInt8>(repeating: 0)
		let session = try keyed.seal(inPlace: &empty, tag: &tag).finish(role: .initiator)
		#expect(session.description == "Session([redacted])")
		_ = try (session.initiatorToResponder).sessionTag()
	}
}
