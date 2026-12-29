// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from Go v1.106.3 tka/{aum,state,tka}_test.go. Cases that need real
// signatures or serialized bytes are compared with Go in GoFixtureTests.
import Crypto
import Testing

@testable import TailnetLock

private let key = LockKey(votes: 2, publicKey: Array(repeating: 1, count: 32))
private let key2 = LockKey(votes: 2, publicKey: Array(repeating: 2, count: 32))

/// Go's fakeAUM: an unsigned no-op whose key ID varies its hash.
private func fake(
	_ seed: UInt8,
	after parent: AUM? = nil,
	signedBy keys: [LockKey] = []
) -> AUM {
	AUM(
		kind: .noOp,
		previousHash: parent?.hash.bytes,
		keyID: [seed],
		signatures: keys.map { AUM.Signature(keyID: $0.publicKey, signature: nil) }
	)
}

@Suite("tka state")
struct LockStateTests {
	@Test("TestAUMWeight")
	func weight() {
		let state = LockState(keys: [key, key2])
		#expect(fake(0).weight(in: LockState()) == 0)
		#expect(fake(0, signedBy: [key]).weight(in: LockState()) == 0)
		#expect(fake(0, signedBy: [key]).weight(in: state) == 2)
		#expect(fake(0, signedBy: [key, key2]).weight(in: state) == 4)
		#expect(fake(0, signedBy: [key, key]).weight(in: state) == 2)
	}

	@Test("TestAUMHashes")
	func hashes() {
		var update = AUM(kind: .addKey, key: LockKey(votes: 0, publicKey: nil))
		let (hash, digest) = (update.hash, update.signatureDigest)
		update.signatures = [AUM.Signature(keyID: [1, 2, 3, 4], signature: nil)]
		#expect(update.signatureDigest == digest)
		#expect(update.hash != hash)
	}

	@Test("TestApplyUpdateErrors")
	func applyErrors() throws {
		let state = LockState(keys: [key], stateID1: 42)
		#expect(throws: TailnetLockError.duplicateKey) {
			try state.applying(AUM(kind: .addKey, key: key))
		}
		#expect(throws: TailnetLockError.unknownKey) {
			try LockState().applying(AUM(kind: .removeKey, key: key))
		}
		#expect(throws: TailnetLockError.unknownKey) {
			try LockState().applying(AUM(kind: .updateKey, keyID: [1]))
		}
		#expect(throws: TailnetLockError.invalidMessage("excessive key weight")) {
			try state.applying(AUM(kind: .updateKey, keyID: key.publicKey, votes: 99_999))
		}
		#expect(throws: TailnetLockError.stateIDMismatch) {
			try state.applying(AUM(kind: .checkpoint, state: LockState(stateID1: 1)))
		}
		let added = try state.applying(AUM(kind: .addKey, key: key2))
		#expect(throws: TailnetLockError.parentMismatch) {
			try added.applying(
				AUM(kind: .removeKey, previousHash: [0x12, 0x34], keyID: key.publicKey)
			)
		}
	}

	@Test("TestComputeStateAt")
	func stateAt() throws {
		let genesis = fake(0)
		let add = AUM(kind: .addKey, previousHash: genesis.hash.bytes, key: key)
		let last = fake(1, after: add)
		let authority = try Authority(updates: [last, genesis, add], lastAncestor: nil)
		let id = try key.id
		#expect(throws: TailnetLockError.unknownKey) {
			try authority.state(at: genesis.hash).key(id: id)
		}
		for update in [add, last] {
			let state = try authority.state(at: update.hash)
			#expect(state.lastHash == update.hash)
			#expect(try state.key(id: id) == key)
		}
		#expect(throws: TailnetLockError.missingUpdate) { try authority.state(at: fake(9).hash) }
	}

	@Test("TestOpenAuthority")
	func open() throws {
		//        /- L1
		// G1 - I1 - I2 - I3 - L2 (signed)
		//                  \- L3
		// G2 - L4
		let g1 = AUM(kind: .addKey, key: key)
		let i1 = fake(2, after: g1)
		let siblings = (0..<8).map { fake($0, after: i1) }.sorted { $0.hash < $1.hash }
		let (i2, l1) = (siblings[0], siblings[7])
		let i3 = fake(5, after: i2)
		// The signed leaf wins although an unsigned sibling has a lower hash.
		let leaves = (0..<8).map { fake($0, after: i3) }
		let l2 = try #require(
			(8..<64).map { fake($0, after: i3, signedBy: [key]) }.first { signed in
				leaves.contains { $0.hash < signed.hash }
			}
		)
		let l3 = try #require(leaves.first { $0.hash < l2.hash })
		let g2 = fake(8)
		let stored = [g1, i1, l1, i2, i3, l2, l3, g2, fake(9, after: g2)]
		let authority = try Authority(updates: stored, lastAncestor: i1.hash)
		#expect(authority.head == l2.hash)
		#expect(authority.oldestAncestor == g1.hash)
		#expect(try authority.state.key(id: key.id) == key)
		#expect(throws: TailnetLockError.ambiguousChain) {
			try Authority(updates: stored, lastAncestor: nil)
		}
	}

	@Test("TestOpenAuthority_EmptyErrors")
	func openEmpty() {
		#expect(throws: TailnetLockError.self) { try Authority(updates: [], lastAncestor: nil) }
	}

	@Test("TestBootstrapWithInvalidAUMs, TestCreateFailsIfWrongSigningKey")
	func invalidBootstrap() throws {
		for genesis in [AUM(kind: .noOp), AUM(kind: .checkpoint)] {
			#expect(throws: TailnetLockError.notCheckpoint) { try Authority(bootstrap: genesis) }
		}
		#expect(throws: TailnetLockError.invalidMessage("wrong number of disablement values")) {
			try Authority(bootstrap: AUM(kind: .checkpoint, state: LockState()))
		}
		let state = LockState(disablementValues: [Array(repeating: 0, count: 32)], keys: [key])
		var genesis = AUM(kind: .checkpoint, state: state)
		#expect(throws: TailnetLockError.unsigned) { try Authority(bootstrap: genesis) }
		let digest = genesis.signatureDigest.bytes
		let other = Curve25519.Signing.PrivateKey()
		genesis.signatures = [
			AUM.Signature(
				keyID: Array(other.publicKey.rawRepresentation),
				signature: Array(try other.signature(for: digest))
			)
		]
		#expect(throws: TailnetLockError.unknownKey) { try Authority(bootstrap: genesis) }
	}

	@Test("Hash text rejects wrong lengths and characters")
	func hashText() throws {
		let hash = fake(0).hash
		#expect(try AUMHash(text: hash.description) == hash)
		for text in ["", String(hash.description.dropLast()), String(repeating: "1", count: 52)] {
			#expect(throws: TailnetLockError.invalidHashText) { try AUMHash(text: text) }
		}
	}
}
