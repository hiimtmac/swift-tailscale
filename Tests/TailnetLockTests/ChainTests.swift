// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from Go v1.106.3 tka/{sync,tailchonk}_test.go. Go's test chains are
// unsigned; these are built directly, and only `inform` needs signatures.
import Testing

@testable import TailnetLock

/// Named updates linked by lines such as `A -> B -> C`. Names listed as
/// checkpoints carry a state, which makes them places to compact to.
private struct TestChain {
	private(set) var updates: [String: AUM] = [:]

	init(
		_ lines: String...,
		checkpoints: Set<String> = []
	) {
		for line in lines {
			var parent: AUM?
			for name in line.split(separator: " -> ").map(String.init) {
				let update = updates[name] ?? make(name, after: parent, isCheckpoint: checkpoints.contains(name))
				updates[name] = update
				parent = update
			}
		}
	}

	/// The key ID varies the hash, as Go's hashSeed does, until earlier siblings
	/// have lower hashes. The first line is therefore the active chain.
	private func make(
		_ name: String,
		after parent: AUM?,
		isCheckpoint: Bool
	) -> AUM {
		let previous = parent?.hash.bytes
		let siblings = updates.values.filter { $0.previousHash == previous }
		for seed in UInt8.min...UInt8.max {
			let update = AUM(
				kind: isCheckpoint ? .checkpoint : .noOp,
				previousHash: previous,
				keyID: Array(name.utf8) + [seed],
				state: isCheckpoint ? LockState() : nil
			)
			if siblings.allSatisfy({ $0.hash < update.hash }) { return update }
		}
		preconditionFailure("no seed orders \(name) after its siblings")
	}

	func hash(_ name: String) -> AUMHash { updates[name]!.hash }

	func authority(_ names: String...) throws -> Authority {
		let selected = names.isEmpty ? Array(updates.values) : names.map { updates[$0]! }
		return try Authority(updates: selected, lastAncestor: nil)
	}

	func names(_ hashes: some Sequence<AUMHash>) -> Set<String> {
		let hashes = Set(hashes)
		return Set(updates.filter { hashes.contains($0.value.hash) }.keys)
	}
}

@Suite("tka chains")
struct ChainTests {
	@Test("TestSyncOffer: the head, recent checkpoints and the oldest update")
	func offer() throws {
		let short = TestChain("A1 -> A2 -> A3 -> A4 -> A5")
		let offer = try short.authority().offer
		#expect(offer == LockOffer(head: short.hash("A5"), ancestors: [short.hash("A1")]))

		let names = (0..<1800).map { "A\($0)" }
		let long = TestChain(
			names.joined(separator: " -> "),
			checkpoints: Set(stride(from: 0, to: 1800, by: 50).map { "A\($0)" })
		)
		let bounded = try long.authority().offer
		#expect(bounded.head == long.hash("A1799"))
		let expected = stride(from: 1750, through: 800, by: -50).map { long.hash("A\($0)") }
		#expect(bounded.ancestors == expected + [long.hash("A0")])
	}

	@Test("TestMissingAUMs_FastForward")
	func fastForward() throws {
		let chain = TestChain("A1 -> A2 -> A3 -> A4")
		let (behind, ahead) = (try chain.authority("A1", "A2"), try chain.authority())
		#expect(try behind.missingUpdates(for: ahead.offer).map(\.hash) == [chain.hash("A2")])
		#expect(
			try ahead.missingUpdates(for: behind.offer).map(\.hash) == [chain.hash("A3"), chain.hash("A4")]
		)
		#expect(try ahead.missingUpdates(for: ahead.offer).isEmpty)
	}

	@Test("TestMissingAUMs_Fork, TestComputeSyncIntersection_ForkSmallDiff")
	func fork() throws {
		let chain = TestChain("A1 -> A2 -> A3 -> A4", "A3 -> F1")
		let left = try chain.authority("A1", "A2", "A3", "F1")
		let right = try chain.authority("A1", "A2", "A3", "A4")
		#expect(
			try left.missingUpdates(for: right.offer).map(\.hash) == ["A2", "A3", "F1"].map(chain.hash)
		)
		#expect(
			try right.missingUpdates(for: left.offer).map(\.hash) == ["A2", "A3", "A4"].map(chain.hash)
		)
		let unrelated = try TestChain("B1 -> B2").authority()
		#expect(throws: TailnetLockError.noIntersection) { try left.missingUpdates(for: unrelated.offer) }
	}

	@Test("TestCompact")
	func compact() throws {
		let chain = TestChain(
			"A -> B -> C -> C2 -> D -> E -> F -> G -> H",
			"C2 -> F1 -> F2",
			"C2 -> OLD",
			"G -> G2",
			checkpoints: ["A", "B", "C", "D"]
		)
		var authority = try chain.authority()
		let before = authority.state
		let discarded = try authority.compact(minimumChain: 2, young: [chain.hash("F1")])
		#expect(chain.names(discarded) == ["A", "B", "OLD"])
		#expect(authority.oldestAncestor == chain.hash("C"))
		#expect(authority.state == before)
		let reopened = try Authority(
			updates: Array(authority.updates.values),
			lastAncestor: authority.oldestAncestor
		)
		#expect(reopened.oldestAncestor == chain.hash("C") && reopened.head == authority.head)
	}

	@Test(
		"TestMarkActiveChain: the new oldest update is a checkpoint",
		arguments: [
			(2, "A", "A", "A"), (2, "A -> B -> C -> D", "ABCD", "B"),
			(5, "A -> B -> C -> D -> E -> F -> G -> H", "ABCDEFGH", "C"),
			(2, "A -> B -> C -> D -> E", "ABDE", "B"),
		]
	)
	func activeChain(
		minimum: Int,
		line: String,
		checkpoints: String,
		oldest: String
	) throws {
		let chain = TestChain(line, checkpoints: Set(checkpoints.map(String.init)))
		var authority = try chain.authority()
		try authority.compact(minimumChain: minimum, young: [])
		#expect(authority.oldestAncestor == chain.hash(oldest))
		#expect(chain.names(authority.updates.keys).min() == oldest)
	}

	@Test("TestMarkAncestorIntersectionAUMs: a young fork moves the oldest update back")
	func forkCompaction() throws {
		let chain = TestChain(
			"A -> B -> C -> D -> E -> F -> G",
			"F -> F1",
			"D -> F2",
			"B -> F3",
			checkpoints: ["A", "B", "D", "F"]
		)
		var authority = try chain.authority()
		let young = Set(["F1", "F2", "F3"].map(chain.hash))
		#expect(chain.names(try authority.compact(minimumChain: 1, young: young)) == ["A"])
		#expect(authority.oldestAncestor == chain.hash("B"))

		// The fork leaves at C, which is not a checkpoint, so B is the oldest.
		let earlier = TestChain(
			"A -> B -> C -> D -> E -> F",
			"C -> FORK",
			checkpoints: ["A", "B", "E"]
		)
		authority = try earlier.authority()
		#expect(
			earlier.names(try authority.compact(minimumChain: 1, young: [earlier.hash("FORK")])) == ["A"]
		)
		#expect(authority.oldestAncestor == earlier.hash("B"))
	}

	@Test("TestCompactLongButYoung")
	func longButYoung() throws {
		let names = (0..<200).map { "A\($0)" }
		let chain = TestChain(
			names.joined(separator: " -> "),
			checkpoints: Set(stride(from: 0, to: 200, by: 50).map { "A\($0)" })
		)
		var authority = try chain.authority()
		#expect(try authority.compact(minimumChain: 5, young: Set(authority.updates.keys)).isEmpty)
		#expect(authority.oldestAncestor == chain.hash("A0"))
		#expect(try authority.compact(young: []).count == 150)
	}
}
