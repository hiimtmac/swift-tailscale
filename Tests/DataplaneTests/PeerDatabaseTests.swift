// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from ts_runtime::peer_tracker::peer_db::test at b44db0da2dc2.
import BART
import Control
@testable import DataplaneNative
import Keys
import Testing
import Transport

@testable import Dataplane

private func validate(
	_ db: borrowing PeerDatabase,
	_ node: Control::Node,
	_ id: PeerID
) {
	let fields: [PeerIndex] =
		[
			.id(id), .nodeKey(node.key), .stableID(node.stableId), .controlID(node.id),
			.discoKey(node.discoKey), .name(String(node.name.dropLast())),
		] + node.addresses.map { .address($0.ip.address) }
	for field in fields {
		#expect(db.lookup(field) == id)
		#expect(db.get(field)?.node.stableId == node.stableId)
	}
	#expect(db.lookup(.name(PeerNode(node).hostname)) != nil)
	#expect(db.discoKey(for: id) == node.discoKey)
	for route in PeerNode(node).acceptedRoutes {
		let matches = db.peers(accepting: route)
		#expect(!matches.isEmpty)
		#expect(matches.contains { $0.id == id })
	}
}

@Suite("ts_runtime::peer_tracker::peer_db::test")
struct PeerDatabaseTests {
	@Test("test_indices")
	func indices() throws {
		var db = PeerDatabase()
		let node = try Control::Node.peerNode(1)
		let id = db.upsert(node)
		validate(db, node, id)
	}

	@Test("test_names")
	func names() throws {
		var db = PeerDatabase()
		var nodes = try (1...3).map { try Control::Node.peerNode($0) }
		nodes[0].name = "test.ts.net."
		nodes[1].name = "test.ts2.net."
		nodes[2].name = "test"
		let ids = nodes.map { db.upsert($0) }
		#expect(db.lookup(.name("test")) == ids[2])
		#expect(db.lookup(.name("test.ts.net")) == ids[0])
		#expect(db.lookup(.name("test.ts2.net")) == ids[1])
		// Updating an unrelated field does not steal the colliding hostname.
		nodes[0].online = true
		#expect(db.upsert(nodes[0]) == ids[0])
		#expect(db.lookup(.name("test")) == ids[2])
		_ = db.remove(.id(ids[0]))
		#expect(db.lookup(.name("test")) == ids[2])
		_ = db.remove(.id(ids[2]))
		#expect(db.lookup(.name("test")) == nil)
		#expect(db.lookup(.name("test.ts2.net")) == ids[1])
	}

	@Test("prop_one_node_indices", arguments: UInt64(0)..<64)
	func oneNode(seed: UInt64) throws {
		var db = PeerDatabase()
		let node = try Control::Node.peerNode(Int(seed) + 1, seed: seed)
		let id = db.upsert(node)
		validate(db, node, id)
	}

	@Test("prop_many_nodes_indexed", arguments: UInt64(0)..<64)
	func manyNodes(seed: UInt64) throws {
		var db = PeerDatabase()
		let nodes = try (1...16).map { try Control::Node.peerNode($0, seed: seed) }
		let ids = nodes.map { db.upsert($0) }
		for (node, id) in zip(nodes, ids) { validate(db, node, id) }
	}

	@Test("prop_remove", arguments: UInt64(0)..<64)
	func remove(seed: UInt64) throws {
		var db = PeerDatabase()
		let nodes = try (1...16).map { try Control::Node.peerNode($0, seed: seed) }
		let ids = nodes.map { db.upsert($0) }
		for (node, id) in zip(nodes, ids) {
			let removed = db.remove(.id(id))
			#expect(removed?.id == id)
			#expect(removed?.node.stableId == node.stableId)
			#expect(db.get(.id(id)) == nil)
			#expect(db.discoKey(for: id) == nil)
		}
		#expect(Bool(db.isEmpty))
		#expect(db.indexCount == 0)
	}
}

@Suite("Peer database updates")
struct PeerDatabaseUpdateTests {
	@Test(
		"Every public-key byte survives replacement, absent Disco identity and owned snapshots",
		arguments: 0..<32
	)
	func keyReplacementBytes(_ byte: Int) throws {
		var database = PeerDatabase()
		var original = try Control::Node.peerNode(1)
		let initialBytes = InlineArray<32, UInt8>(repeating: 7)
		original.key = NodePublicKey(bytes: initialBytes)
		original.discoKey = DiscoPublicKey(bytes: initialBytes)
		let id = database.upsert(original)
		let stored = database.get(.id(id))
		let snapshot = try #require(stored)
		var changedBytes = initialBytes
		changedBytes[byte] = 8
		var updated = original
		updated.key = NodePublicKey(bytes: changedBytes)
		updated.discoKey = DiscoPublicKey(bytes: changedBytes)
		#expect(database.upsert(updated) == id)
		#expect(database.lookup(.nodeKey(original.key)) == nil)
		#expect(database.lookup(.discoKey(original.discoKey)) == nil)
		#expect(database.lookup(.nodeKey(updated.key)) == id)
		#expect(database.lookup(.discoKey(updated.discoKey)) == id)
		#expect(database.discoKey(for: id) == updated.discoKey)
		#expect(snapshot.node.key == original.key)
		#expect(snapshot.node.discoKey == original.discoKey)
		let previousDisco = updated.discoKey
		updated.discoKey = DiscoPublicKey(bytes: .init(repeating: 0))
		#expect(database.upsert(updated) == id)
		#expect(database.lookup(.discoKey(previousDisco)) == nil)
		#expect(database.discoKey(for: id) == nil)
		#expect(database.remove(.id(id))?.node.key == updated.key)
		#expect(database.discoKey(for: id) == nil)
		#expect(database.indexCount == 0)
		#expect(snapshot.node.key == original.key)
	}

	@Test("Stable identity survives index replacement; old indexes and shared routes disappear")
	func replacement() throws {
		var db = PeerDatabase()
		let old = try Control::Node.peerNode(1)
		let id = db.upsert(old)
		var updated = try Control::Node.peerNode(2)
		updated.stableId = old.stableId
		#expect(db.upsert(updated) == id)
		validate(db, updated, id)
		#expect(db.lookup(.controlID(old.id)) == nil)
		#expect(db.lookup(.nodeKey(old.key)) == nil)
		#expect(db.lookup(.discoKey(old.discoKey)) == nil)
		#expect(db.lookup(.address(old.addresses[0].ip.address)) == nil)
		#expect(db.lookup(.name("host1")) == nil)
		// The old route is gone and the new one does not cover it. The pinned BART
		// prefix lookup would return it anyway (P1); the covering lookup does not.
		// Removing the new node below must empty every index.
		#expect(db.peers(accepting: old.allowedIps!.last!.prefix).isEmpty)
		_ = db.remove(.stableID(old.stableId))
		#expect(db.indexCount == 0)
		#expect(db.upsert(old).rawValue > id.rawValue)
	}

	@Test("Closest route returns every peer at that prefix, then falls back on removal")
	func overlappingRoutes() throws {
		var db = PeerDatabase()
		let broad = try IPPrefixText("10.0.0.0/8")
		let narrow = try IPPrefixText("10.1.0.0/16")
		var a = try Control::Node.peerNode(1)
		var b = try Control::Node.peerNode(2)
		var c = try Control::Node.peerNode(3)
		a.allowedIps = [broad]
		b.allowedIps = [narrow]
		c.allowedIps = [narrow]
		let ids = [db.upsert(a), db.upsert(b), db.upsert(c)]
		let query = try IPPrefixText("10.1.2.0/24").prefix
		#expect(Set(db.peers(accepting: query).map(\.id)) == Set(ids[1...]))
		#expect(db.peers(accepting: broad.prefix).map(\.id) == [ids[0]])
		_ = db.remove(.id(ids[1]))
		#expect(db.peers(accepting: query).map(\.id) == [ids[2]])
		db.retain { id, _ in id == ids[0] }
		#expect(db.peers(accepting: query).map(\.id) == [ids[0]])
		db.retain { _, _ in false }
		#expect(db.indexCount == 0)
	}

	@Test("Address routing returns only peers whose route covers the address")
	func addressRouting() throws {
		var db = PeerDatabase()
		var a = try Control::Node.peerNode(1)
		var b = try Control::Node.peerNode(2)
		a.allowedIps = try [IPPrefixText("10.1.0.0/16")]
		b.allowedIps = try [IPPrefixText("10.0.0.0/8"), IPPrefixText("100.64.0.1/32")]
		let ids = [db.upsert(a), db.upsert(b)]
		let address = { (text: String) in try IPPrefixText(text + "/32").prefix.address }
		#expect(try db.peers(routingTo: address("10.1.2.3")).map(\.id) == [ids[0]])
		// A lone leaf route under the first octet must not match other addresses.
		#expect(try db.peers(routingTo: address("10.2.3.4")).map(\.id) == [ids[1]])
		#expect(try db.peers(routingTo: address("100.64.0.1")).map(\.id) == [ids[1]])
		#expect(try db.peers(routingTo: address("100.99.1.2")).isEmpty)
	}

	@Test("A node key moving between peers keeps the new owner's index entry")
	func swappedKeys() throws {
		var db = PeerDatabase()
		var a = try Control::Node.peerNode(1)
		var b = try Control::Node.peerNode(2)
		let ids = [db.upsert(a), db.upsert(b)]
		swap(&a.key, &b.key)
		db.upsert(a)
		db.upsert(b)
		#expect(db.lookup(.nodeKey(a.key)) == ids[0])
		#expect(db.lookup(.nodeKey(b.key)) == ids[1])
	}

	@Test("Addresses and names moving between peers keep the new owner's index entries")
	func swappedAddressesAndNames() throws {
		var db = PeerDatabase()
		var a = try Control::Node.peerNode(1)
		var b = try Control::Node.peerNode(2)
		let ids = [db.upsert(a), db.upsert(b)]
		swap(&a.addresses, &b.addresses)
		swap(&a.name, &b.name)
		// The peer that takes the entries is updated first, as in a netmap ordered by control ID.
		db.upsert(b)
		db.upsert(a)
		for prefix in a.addresses { #expect(db.lookup(.address(prefix.ip.address)) == ids[0]) }
		for prefix in b.addresses { #expect(db.lookup(.address(prefix.ip.address)) == ids[1]) }
		let names = try [#require(PeerNode(a).fqdn), #require(PeerNode(b).fqdn)]
		#expect(db.lookup(.name(names[0])) == ids[0])
		#expect(db.lookup(.name(names[1])) == ids[1])
		db.remove(.id(ids[0]))
		for prefix in b.addresses { #expect(db.lookup(.address(prefix.ip.address)) == ids[1]) }
		#expect(db.lookup(.name(names[1])) == ids[1])
	}

	@Test("Wire projection preserves explicit empty routes, optional Disco and DERP fallbacks")
	func projection() throws {
		var node = try Control::Node.peerNode(1)
		node.allowedIps = nil
		#expect(PeerNode(node).acceptedRoutes == node.addresses.map(\.prefix))
		node.allowedIps = []
		#expect(PeerNode(node).acceptedRoutes.isEmpty)
		node.homeDerp = 0
		node.legacyDerpString = "127.3.3.40:9"
		#expect(PeerNode(node).derpRegion == 9)
		node.homeDerp = 7
		#expect(PeerNode(node).derpRegion == 7)
		node.homeDerp = 0
		node.legacyDerpString = ""
		node.hostInfo.netInfo = .init()
		node.hostInfo.netInfo!.preferredDerp = 4
		#expect(PeerNode(node).derpRegion == 4)
		node.discoKey = DiscoPublicKey(bytes: .init(repeating: 0))
		var db = PeerDatabase()
		let id = db.upsert(node)
		#expect(db.lookup(.discoKey(node.discoKey)) == nil)
		#expect(db.discoKey(for: id) == nil)
	}
}

extension Control::Node {
	static func peerNode(
		_ number: Int,
		seed: UInt64 = 0
	) throws -> Control::Node {
		var node = Control::Node()
		node.id = Int64(number)
		node.stableId = "stable-\(seed)-\(number)"
		node.name = "host\(number).tail\(seed).ts.net."
		var bytes = InlineArray<32, UInt8>(repeating: UInt8(truncatingIfNeeded: seed))
		bytes[0] = UInt8(truncatingIfNeeded: number)
		bytes[1] = UInt8(truncatingIfNeeded: number >> 8)
		node.key = NodePublicKey(bytes: bytes)
		// Keep the synthetic Disco keys outside the low-order encodings, including seed zero.
		bytes[2] = 0x42
		node.discoKey = DiscoPublicKey(bytes: bytes)
		node.addresses = try [
			IPPrefixText("100.64.\(number / 256).\(number % 256)/32"),
			IPPrefixText("fd7a::\(String(number, radix: 16))/128"),
		]
		node.allowedIps = try node.addresses + [IPPrefixText("10.\(number % 8).0.0/16")]
		node.homeDerp = 1
		return node
	}
}
