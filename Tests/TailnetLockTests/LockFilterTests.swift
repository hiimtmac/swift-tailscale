// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from Go v1.106.3 ipn/ipnlocal/tailnet-lock_test.go TestTKAFilterNetmap and
// TestRotationTracker.
import Keys
import Testing

@testable import TailnetLock

@Suite("Tailnet Lock peer filter")
struct LockFilterTests {
	private struct Fixture {
		let signer = LockSigner()
		let authority: Authority

		init() throws {
			authority = try Authority(bootstrap: signer.genesis())
		}

		func peer(
			_ id: Int64,
			_ nodeKey: NodePublicKey = NodeKeyPair().publicKey,
			_ signature: [UInt8] = [],
			isExempt: Bool = false
		) -> LockFilter.Peer {
			LockFilter.Peer(id: id, nodeKey: nodeKey, signature: signature, isExempt: isExempt)
		}

		/// A signature chain of `length` rotations after a direct signature.
		func chain(
			_ length: Int,
			key: borrowing NetworkLockPrivateKey
		) throws -> [(NodePublicKey, [UInt8])] {
			let first = NodeKeyPair().publicKey
			var chain = [
				(first, try signer.signature(for: first, rotationKey: LockSigner.bytes(key.publicKey)))
			]
			for _ in 0..<length { chain.append(try next(chain[chain.count - 1].1, key: key)) }
			return chain
		}

		func next(
			_ signature: [UInt8],
			key: borrowing NetworkLockPrivateKey
		) throws -> (NodePublicKey, [UInt8]) {
			let nodeKey = NodeKeyPair().publicKey
			return (nodeKey, try NodeKeySignature.resigning(signature, for: nodeKey, with: key))
		}

		/// Joins with a pre-signed auth key that `credentialKey` can use repeatedly.
		func joined(_ credentialKey: borrowing NetworkLockPrivateKey) throws -> (NodePublicKey, [UInt8]) {
			var credential = NodeKeySignature(
				kind: NodeKeySignature.Kind.credential,
				keyID: signer.publicKey,
				wrappingPublicKey: LockSigner.bytes(credentialKey.publicKey)
			)
			credential.signature = try signer.key.signature(for: credential.signatureDigest.bytes)
			let nodeKey = NodeKeyPair().publicKey
			return (nodeKey, try NodeKeySignature.signing(nodeKey, by: credential, with: credentialKey))
		}
	}

	@Test("TestTKAFilterNetmap")
	func netmap() throws {
		let fixture = try Fixture()
		let n1 = NodeKeyPair().publicKey
		let good = try fixture.signer.signature(for: n1)
		let n4 = NodeKeyPair().publicKey
		let intact = try fixture.signer.signature(for: n4)
		var broken = try NodeKeySignature(serialized: intact.span)
		broken.signature?[3] ^= 42
		let rotationKey = NetworkLockPrivateKey()
		let rotated = try fixture.chain(1, key: rotationKey)
		let authKey = NetworkLockPrivateKey()
		let (join1, join2) = (try fixture.joined(authKey), try fixture.joined(authKey))
		var filter = LockFilter()
		var peers = [
			fixture.peer(1, n1, good),
			fixture.peer(2),
			fixture.peer(3, NodeKeyPair().publicKey, good),
			fixture.peer(4, n4, broken.serialized()),
			fixture.peer(5, NodeKeyPair().publicKey, isExempt: true),
			fixture.peer(50, rotated[0].0, rotated[0].1),
			fixture.peer(51, rotated[1].0, rotated[1].1),
			fixture.peer(60, join1.0, join1.1),
			fixture.peer(61, join2.0, join2.1),
		]
		let expected: [Int64: LockFilter.Rejection] = [
			2: .unsigned, 3: .invalid(.wrongNodeKey), 4: .invalid(.invalidSignature), 50: .replacedKey,
		]
		#expect(filter.rejections(among: peers, by: fixture.authority) == expected)
		// Remembered verdicts give the same answer, and a changed peer is checked again.
		#expect(filter.rejections(among: peers, by: fixture.authority) == expected)
		peers[0].signature = rotated[1].1
		#expect(filter.rejections(among: peers, by: fixture.authority)[1] == .invalid(.wrongNodeKey))

		// Two successors of one key: neither can be shown to be the newer.
		let (n7, n8) = (
			try fixture.next(rotated[1].1, key: rotationKey), try fixture.next(rotated[1].1, key: rotationKey)
		)
		peers = [
			fixture.peer(1, n1, good),
			fixture.peer(51, rotated[1].0, rotated[1].1),
			fixture.peer(7, n7.0, n7.1),
			fixture.peer(8, n8.0, n8.1),
		]
		#expect(Set(filter.rejections(among: peers, by: fixture.authority).keys) == [51, 7, 8])

		// Repeated rotation, past the length at which chains are trimmed.
		let long = try fixture.chain(40, key: rotationKey).suffix(2)
		peers = long.enumerated().map { fixture.peer(Int64($0.offset), $0.element.0, $0.element.1) }
		#expect(filter.rejections(among: peers, by: fixture.authority) == [0: .replacedKey])
	}

	@Test("TestRotationTracker: the longest chain of one rotation key wins")
	func longestChain() throws {
		let fixture = try Fixture()
		let key = NetworkLockPrivateKey()
		// Independent chains with the same rotation key, so none names another's keys.
		let chains = try [1, 2, 2, 3].map { try fixture.chain($0, key: key).last! }
		let peers = chains.enumerated().map { fixture.peer(Int64($0.offset), $0.element.0, $0.element.1) }
		var filter = LockFilter()
		#expect(Set(filter.rejections(among: peers, by: fixture.authority).keys) == [0, 1, 2])
		#expect(Set(filter.rejections(among: peers[..<3], by: fixture.authority).keys) == [0, 1, 2])
	}

	@Test("A key that the tailnet stops trusting invalidates remembered verdicts")
	func removedKey() throws {
		let fixture = try Fixture()
		let second = LockSigner()
		var authority = fixture.authority
		let add = try fixture.signer.sign(
			AUM(
				kind: .addKey,
				previousHash: authority.head.bytes,
				key: LockKey(votes: 1, publicKey: second.publicKey)
			)
		)
		try authority.inform([add])
		let nodeKey = NodeKeyPair().publicKey
		let peers = [fixture.peer(1, nodeKey, try second.signature(for: nodeKey))]
		var filter = LockFilter()
		#expect(filter.rejections(among: peers, by: authority).isEmpty)
		let remove = try fixture.signer.sign(
			AUM(kind: .removeKey, previousHash: authority.head.bytes, keyID: second.publicKey)
		)
		try authority.inform([remove])
		#expect(filter.rejections(among: peers, by: authority) == [1: .invalid(.unknownKey)])
	}
}
