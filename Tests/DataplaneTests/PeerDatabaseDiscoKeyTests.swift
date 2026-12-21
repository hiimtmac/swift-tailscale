// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Keys
import Testing
import Transport

@testable import Control
@testable import DataplaneNative

// Go v1.106 magicsock_test.go: TestReceiveTSMPDiscoKeyAdvertisement,
// TestHandleDiscoKeyAdvertisementControlKeyPreservedInPeermap,
// TestUpsertPeerTSMPKeyPreservedOnControlUpdate and
// TestUpsertPeerControlRotationAfterTSMP (DX6). Several peers may hold one disco
// key, as in Go's `peerMap.nodesOfDisco`; peermap_test.go covers that index.
@Suite("Peer database disco keys from TSMP")
struct PeerDatabaseDiscoKeyTests {
	static let dkA = DiscoPublicKey(bytes: InlineArray(repeating: 0xa1))
	static let dkB = DiscoPublicKey(bytes: InlineArray(repeating: 0xb2))
	static let dkC = DiscoPublicKey(bytes: InlineArray(repeating: 0xc3))

	static func owners(
		of key: DiscoPublicKey,
		in database: borrowing PeerDatabase
	) -> [PeerID] {
		database.owners(ofDiscoKey: key).map(Array.init) ?? []
	}

	static func peer(_ number: Int, disco: DiscoPublicKey) throws -> Control::Node {
		var node = try Control::Node.peerNode(number)
		node.discoKey = disco
		return node
	}

	@Test("TestReceiveTSMPDiscoKeyAdvertisement and ControlKeyPreservedInPeermap: both keys stay indexed")
	func advertisement() throws {
		var database = PeerDatabase()
		let id = try database.upsert(Self.peer(1, disco: Self.dkA))
		let learned = database.learnTSMPDiscoKey(Self.dkB, for: id)
		#expect(learned)
		#expect(database.discoKey(for: id) == Self.dkB)
		#expect(database.lookup(.discoKey(Self.dkA)) == id)
		#expect(database.lookup(.discoKey(Self.dkB)) == id)
		// The same advertisement again changes nothing.
		let repeated = database.learnTSMPDiscoKey(Self.dkB, for: id)
		#expect(!repeated)
	}

	@Test("TestUpsertPeerTSMPKeyPreservedOnControlUpdate: a control update keeps the TSMP key")
	func controlUpdate() throws {
		var database = PeerDatabase()
		let id = try database.upsert(Self.peer(1, disco: Self.dkA))
		database.learnTSMPDiscoKey(Self.dkB, for: id)
		try database.upsert(Self.peer(1, disco: Self.dkC))
		#expect(database.lookup(.discoKey(Self.dkB)) == id)
		#expect(database.lookup(.discoKey(Self.dkC)) == id)
		#expect(database.lookup(.discoKey(Self.dkA)) == nil)
		#expect(database.discoKey(for: id) == Self.dkB)
	}

	@Test(
		"TestUpsertPeerControlRotationAfterTSMP: a restarted peer's new control key becomes active",
		arguments: [false, true]
	)
	func controlRotation(withOtherPeer: Bool) throws {
		var database = PeerDatabase()
		let id = try database.upsert(Self.peer(1, disco: Self.dkA))
		// A second holder of dkA keeps it known, so a global hit cannot hide a
		// stale key on the first peer.
		let other = try withOtherPeer ? database.upsert(Self.peer(2, disco: Self.dkA)) : nil
		// The peer advertised the key control already reported.
		database.learnTSMPDiscoKey(Self.dkA, for: id)
		#expect(database.discoKeys(for: id) == PeerDiscoKeys(control: Self.dkA, tsmp: Self.dkA, tsmpActive: true))
		for key in [Self.dkB, Self.dkC] {
			try database.upsert(Self.peer(1, disco: key))
			let current = database.discoKeys(for: id)
			let keys = try #require(current)
			#expect(keys.active == key && !keys.tsmpActive)
			#expect(keys.tsmp == Self.dkA)
			#expect(database.lookup(.discoKey(key)) == id)
			// The retired control key no longer maps to this peer, though its TSMP key still holds it.
			#expect(Self.owners(of: Self.dkA, in: database).contains(id) == false)
			#expect(database.isKnown(discoKey: Self.dkA) == withOtherPeer)
			if let other { #expect(Self.owners(of: Self.dkA, in: database) == [other]) }
		}
	}

	@Test("A message under the inactive key switches to it; removal drops both keys")
	func sawAndRemove() throws {
		var database = PeerDatabase()
		let id = try database.upsert(Self.peer(1, disco: Self.dkA))
		database.learnTSMPDiscoKey(Self.dkB, for: id)
		let switched = database.sawDiscoKey(Self.dkA, for: id)
		#expect(switched)
		#expect(database.discoKey(for: id) == Self.dkA)
		let unknown = database.sawDiscoKey(Self.dkC, for: id)
		#expect(!unknown)
		database.remove(.id(id))
		#expect(database.lookup(.discoKey(Self.dkA)) == nil && database.lookup(.discoKey(Self.dkB)) == nil)
		#expect(database.discoKeys(for: id) == nil)
	}

	// Go c896e0c, magicsock: TestLowOrderDiscoKey/tsmp.
	@Test("Low-order TSMP advertisements leave the last valid key installed")
	func lowOrderAdvertisement() throws {
		var database = PeerDatabase()
		let id = try database.upsert(Self.peer(1, disco: Self.dkA))
		let learned = database.learnTSMPDiscoKey(Self.dkB, for: id)
		#expect(learned)
		for firstByte: UInt8 in [0, 1] {
			let rejected = DiscoPublicKey(bytes: InlineArray { $0 == 0 ? firstByte : 0 })
			let learnedInvalid = database.learnTSMPDiscoKey(rejected, for: id)
			#expect(!learnedInvalid)
			#expect(database.lookup(.discoKey(rejected)) == nil)
		}
		#expect(database.discoKey(for: id) == Self.dkB)
		#expect(database.lookup(.discoKey(Self.dkA)) == id)
		#expect(database.lookup(.discoKey(Self.dkB)) == id)
	}

	@Test("A low-order control key clears discovery until control supplies a usable value")
	func rejectedControlKey() throws {
		var database = PeerDatabase()
		let id = try database.upsert(Self.peer(1, disco: Self.dkA))
		let learned = database.learnTSMPDiscoKey(Self.dkB, for: id)
		#expect(learned)
		let rejected = DiscoPublicKey(bytes: InlineArray { $0 == 0 ? 1 : 0 })
		let invalid = try Self.peer(1, disco: rejected)
		let current = database.upsert(invalid)
		#expect(current == id)
		#expect(database.lookup(.nodeKey(invalid.key)) == id)
		for key in [Self.dkA, Self.dkB, rejected] {
			#expect(database.lookup(.discoKey(key)) == nil)
		}
		#expect(database.discoKey(for: id) == nil)
		let learnedWhileBlocked = database.learnTSMPDiscoKey(Self.dkB, for: id)
		#expect(!learnedWhileBlocked)
		let restored = try database.upsert(Self.peer(1, disco: Self.dkC))
		#expect(restored == id)
		#expect(database.discoKey(for: id) == Self.dkC)
		#expect(database.lookup(.discoKey(Self.dkB)) == nil)
	}

	// Go HandleDiscoKeyAdvertisement does not check other peers' keys.
	@Test("A TSMP key another peer holds is shared; one for an unknown peer is ignored")
	func sharedAdvertisement() throws {
		var database = PeerDatabase()
		let first = try database.upsert(Self.peer(1, disco: Self.dkA))
		let second = try database.upsert(Self.peer(2, disco: Self.dkB))
		let claimed = database.learnTSMPDiscoKey(Self.dkB, for: first)
		#expect(claimed)
		#expect(database.discoKey(for: first) == Self.dkB)
		#expect(Self.owners(of: Self.dkB, in: database) == [first, second])
		#expect(database.lookup(.discoKey(Self.dkB)) == nil)
		#expect(database.lookup(.discoKey(Self.dkA)) == first)
		let missing = database.learnTSMPDiscoKey(Self.dkC, for: PeerID(99))
		#expect(!missing)
		#expect(database.isKnown(discoKey: Self.dkC) == false)
	}

	// Go v1.106.3 wgengine/magicsock/peermap_test.go.
	@Test("Test_peerMap_nodesOfDisco_upsertCleansOldKey")
	func upsertCleansOldKey() throws {
		var database = PeerDatabase()
		let id = try database.upsert(Self.peer(1, disco: Self.dkA))
		#expect(database.isKnown(discoKey: Self.dkA) == true)
		try database.upsert(Self.peer(1, disco: Self.dkB))
		#expect(database.isKnown(discoKey: Self.dkA) == false)
		#expect(Self.owners(of: Self.dkA, in: database) == [])
		#expect(Self.owners(of: Self.dkB, in: database) == [id])
	}

	@Test("Test_peerMap_nodesOfDisco_deleteCleansKey")
	func deleteCleansKey() throws {
		var database = PeerDatabase()
		let id = try database.upsert(Self.peer(1, disco: Self.dkA))
		#expect(database.isKnown(discoKey: Self.dkA) == true)
		database.remove(.id(id))
		#expect(database.isKnown(discoKey: Self.dkA) == false)
	}

	@Test("Test_peerMap_nodesOfDisco_sharedDiscoKey")
	func sharedDiscoKey() throws {
		var database = PeerDatabase()
		let first = try database.upsert(Self.peer(1, disco: Self.dkA))
		let second = try database.upsert(Self.peer(2, disco: Self.dkA))
		#expect(Self.owners(of: Self.dkA, in: database) == [first, second])
		// An ambiguous key names no single peer.
		#expect(database.lookup(.discoKey(Self.dkA)) == nil)
		database.remove(.id(first))
		#expect(database.isKnown(discoKey: Self.dkA) == true)
		#expect(database.lookup(.discoKey(Self.dkA)) == second)
		database.remove(.id(second))
		#expect(database.isKnown(discoKey: Self.dkA) == false)
	}

	@Test("TestPeerMapNodesOfDiscoMultipleKeySourcesDeleteEndpoint")
	func multipleKeySourcesDelete() throws {
		var database = PeerDatabase()
		let id = try database.upsert(Self.peer(1, disco: Self.dkA))
		database.learnTSMPDiscoKey(Self.dkB, for: id)
		#expect(database.isKnown(discoKey: Self.dkA) == true)
		#expect(database.isKnown(discoKey: Self.dkB) == true)
		database.remove(.id(id))
		#expect(database.isKnown(discoKey: Self.dkA) == false)
		#expect(database.isKnown(discoKey: Self.dkB) == false)
	}

	// The test's final step clears the TSMP key, which the receive path never
	// does (a zero advertisement is malformed), so it ends at the control step.
	@Test("TestPeerMapNodesOfDiscoMultipleKeySourcesUpsertEndpoint")
	func multipleKeySourcesUpsert() throws {
		var database = PeerDatabase()
		let id = try database.upsert(Self.peer(1, disco: Self.dkA))
		database.learnTSMPDiscoKey(Self.dkB, for: id)
		#expect(database.isKnown(discoKey: Self.dkA) == true)
		#expect(database.isKnown(discoKey: Self.dkB) == true)
		var withdrawn = try Control::Node.peerNode(1)
		withdrawn.discoKey = DiscoPublicKey(bytes: InlineArray(repeating: 0))
		database.upsert(withdrawn)
		#expect(database.isKnown(discoKey: Self.dkA) == false)
		#expect(Self.owners(of: Self.dkB, in: database) == [id])
		#expect(database.discoKey(for: id) == Self.dkB)
	}
}
