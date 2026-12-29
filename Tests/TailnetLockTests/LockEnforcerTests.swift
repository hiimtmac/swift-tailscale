// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Keys
import Testing

@testable import Control
@testable import TailnetLock

@Suite("Tailnet Lock enforcement on network maps")
struct LockEnforcerTests {
	private static func node(
		_ id: Int64,
		_ key: NodePublicKey = NodeKeyPair().publicKey,
		_ signature: [UInt8]? = nil
	) -> Control::Node {
		var node = Control::Node()
		node.id = id
		node.key = key
		node.keySignature = signature.map { JSONBytes($0) }
		node.capabilities = [NodeCapability.tailnetLock.name]
		return node
	}

	private static func snapshot(
		node: Control::Node,
		peers: [Control::Node],
		head: AUMHash?
	) -> NetmapSnapshot {
		var snapshot = NetmapSnapshot(node: node)
		snapshot.peers = Dictionary(uniqueKeysWithValues: peers.map { ($0.id, $0) })
		if let head {
			var info = TKAInfo()
			info.head = head.description
			snapshot.tailnetLock = info
		}
		return snapshot
	}

	@Test("Drops unsigned peers and tells whether this node is signed")
	func enforced() async throws {
		let signer = LockSigner()
		let genesis = try signer.genesis()
		let control = FakeControl(try Authority(bootstrap: genesis), genesis: genesis)
		let (own, peer) = (NodeKeyPair().publicKey, NodeKeyPair().publicKey)
		let signed = Self.node(2, peer, try signer.signature(for: peer))
		var enforcer = LockEnforcer()
		var map = Self.snapshot(node: Self.node(1, own), peers: [signed, Self.node(3)], head: genesis.hash)
		try await enforcer.synchronize(with: control, for: map, now: 0)
		#expect(
			enforcer.enforce(on: &map)
				== .enforced(head: genesis.hash, dropped: [3: .unsigned], isSelfSigned: false)
		)
		#expect(Array(map.peers.keys) == [2])
		map = Self.snapshot(
			node: Self.node(1, own, try signer.signature(for: own)),
			peers: [signed],
			head: genesis.hash
		)
		#expect(enforcer.enforce(on: &map) == .enforced(head: genesis.hash, dropped: [:], isSelfSigned: true))
	}

	@Test("Without the capability or a lock nothing is dropped")
	func unlocked() async throws {
		let signer = LockSigner()
		let genesis = try signer.genesis()
		let control = FakeControl(try Authority(bootstrap: genesis), genesis: genesis)
		var plain = Self.node(1)
		plain.capabilities = []
		var enforcer = LockEnforcer()
		var map = Self.snapshot(node: plain, peers: [Self.node(3)], head: genesis.hash)
		try await enforcer.synchronize(with: control, for: map, now: 0)
		#expect(control.requests.isEmpty)
		#expect(enforcer.enforce(on: &map) == .unlocked && map.peers.count == 1)
		map = Self.snapshot(node: Self.node(1), peers: [Self.node(3)], head: nil)
		try await enforcer.synchronize(with: control, for: map, now: 0)
		#expect(enforcer.enforce(on: &map) == .unlocked && map.peers.count == 1)
	}

	@Test("A failed first bootstrap verifies nothing; later failures keep the lock in force")
	func failures() async throws {
		let signer = LockSigner()
		let genesis = try signer.genesis()
		let unsigned = try signer.genesis(secret: [9])
		var broken = unsigned
		broken.signatures = []
		let hostile = FakeControl(try Authority(bootstrap: genesis), genesis: broken)
		var enforcer = LockEnforcer()
		var map = Self.snapshot(node: Self.node(1), peers: [Self.node(3)], head: genesis.hash)
		await #expect(throws: LockSyncError.self) { try await enforcer.synchronize(with: hostile, for: map, now: 0) }
		#expect(enforcer.enforce(on: &map) == .unverified && map.peers.count == 1)

		let control = FakeControl(try Authority(bootstrap: genesis), genesis: genesis)
		try await enforcer.synchronize(with: control, for: map, now: 0)
		// Control now claims that the lock is off, without the secret, and has also
		// taken the capability away.
		var plain = Self.node(1)
		plain.capabilities = []
		map = Self.snapshot(node: plain, peers: [Self.node(3)], head: nil)
		await #expect(throws: LockSyncError.disablementRejected) {
			try await enforcer.synchronize(with: control, for: map, now: 0)
		}
		#expect(
			enforcer.enforce(on: &map)
				== .enforced(head: genesis.hash, dropped: [3: .unsigned], isSelfSigned: false)
		)
		#expect(map.peers.isEmpty)
	}
}
