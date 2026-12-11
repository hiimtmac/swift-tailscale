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
// TestUpsertPeerControlRotationAfterTSMP (DX6). Swift keeps disco keys unique
// per peer, so the rotation test's shared-key variant has no counterpart; a TSMP
// key another peer owns is ignored instead.
@Suite("Peer database disco keys from TSMP")
struct PeerDatabaseDiscoKeyTests {
	static let dkA = DiscoPublicKey(bytes: InlineArray(repeating: 0xa1))
	static let dkB = DiscoPublicKey(bytes: InlineArray(repeating: 0xb2))
	static let dkC = DiscoPublicKey(bytes: InlineArray(repeating: 0xc3))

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

	@Test("TestUpsertPeerControlRotationAfterTSMP: a restarted peer's new control key becomes active")
	func controlRotation() throws {
		var database = PeerDatabase()
		let id = try database.upsert(Self.peer(1, disco: Self.dkA))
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

	@Test("A TSMP key another peer owns, or one for an unknown peer, is ignored")
	func uniqueness() throws {
		var database = PeerDatabase()
		let first = try database.upsert(Self.peer(1, disco: Self.dkA))
		let second = try database.upsert(Self.peer(2, disco: Self.dkB))
		let claimed = database.learnTSMPDiscoKey(Self.dkB, for: first)
		#expect(!claimed)
		#expect(database.lookup(.discoKey(Self.dkB)) == second)
		#expect(database.discoKey(for: first) == Self.dkA)
		let missing = database.learnTSMPDiscoKey(Self.dkC, for: PeerID(99))
		#expect(!missing)
	}
}
