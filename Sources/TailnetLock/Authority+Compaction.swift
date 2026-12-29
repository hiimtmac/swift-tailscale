// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Go v1.106.3 `tka/tailchonk.go` Compact.

extension Authority {
	private struct Marks: OptionSet {
		let rawValue: UInt8
		/// On the active chain, at or after the new oldest update.
		static let active = Self(rawValue: 1)
		static let young = Self(rawValue: 2)
		/// A descendant of a kept update.
		static let leaf = Self(rawValue: 4)
		/// An ancestor of a kept update, back to the active chain.
		static let ancestor = Self(rawValue: 8)
		/// On the active chain, before the new oldest update.
		static let candidate = Self(rawValue: 16)

		var isKept: Bool { !isDisjoint(with: [.active, .young, .leaf, .ancestor]) }
	}

	/// Discards old updates. It keeps the newest `minimumChain` of the active chain,
	/// back to a checkpoint, then `young` updates, and every fork that joins them.
	/// Returns the discarded hashes.
	@discardableResult
	package mutating func compact(
		minimumChain: Int = 24,
		young: Set<AUMHash>
	) throws(TailnetLockError) -> Set<AUMHash> {
		var marks: [AUMHash: Marks] = updates.keys.reduce(into: [:]) { marks, hash in
			marks[hash] = young.contains(hash) ? .young : []
		}
		var ancestor = try markActiveChain(&marks, minimumChain: minimumChain)
		markDescendants(&marks)
		ancestor = try markIntersections(&marks, ancestor: ancestor)
		let discarded = Set(marks.filter { !$0.value.isKept }.keys)
		discard(discarded, advancingTo: ancestor)
		return discarded
	}

	private func storedParent(of hash: AUMHash) throws(TailnetLockError) -> AUMHash? {
		guard let parent = try updates[hash]?.parent, updates[parent] != nil else { return nil }
		return parent
	}

	private func markActiveChain(
		_ marks: inout [AUMHash: Marks],
		minimumChain: Int
	) throws(TailnetLockError) -> AUMHash {
		var cursor = head
		for _ in 0..<minimumChain {
			marks[cursor]?.insert(.active)
			// The stored chain is too short to need compaction.
			guard let parent = try storedParent(of: cursor) else { return cursor }
			cursor = parent
		}
		// Continue to a checkpoint that is old enough, or to the oldest one stored.
		while true {
			marks[cursor]?.insert(.active)
			let parent = try storedParent(of: cursor)
			if updates[cursor]?.kind == .checkpoint, marks[cursor]?.contains(.young) != true || parent == nil {
				break
			}
			guard let parent else { throw .missingUpdate }
			cursor = parent
		}
		let ancestor = cursor
		while let parent = try storedParent(of: cursor) {
			marks[parent]?.insert(.candidate)
			cursor = parent
		}
		return ancestor
	}

	private func markDescendants(_ marks: inout [AUMHash: Marks]) {
		var pending = marks.filter { $0.value.isKept }.map(\.key)
		while let hash = pending.popLast() {
			guard marks[hash]?.contains(.leaf) == false else { continue }
			marks[hash]?.insert(.leaf)
			pending += children[hash] ?? []
		}
	}

	/// Walks back from every kept update until it meets the kept chain. A fork that
	/// leaves the active chain before `ancestor` moves `ancestor` back to a
	/// checkpoint at or before the fork.
	private func markIntersections(
		_ marks: inout [AUMHash: Marks],
		ancestor: AUMHash
	) throws(TailnetLockError) -> AUMHash {
		// Position on the active chain, counted back from the head.
		var depths: [AUMHash: Int] = [:]
		var cursor: AUMHash? = head
		while let hash = cursor {
			depths[hash] = depths.count
			cursor = try storedParent(of: hash)
		}
		guard var deepest = depths[ancestor] else { throw .missingUpdate }
		for hash in marks.filter({ $0.value.isKept && depths[$0.key] == nil }).map(\.key) {
			var cursor = hash
			while depths[cursor] == nil, marks[cursor]?.contains(.ancestor) == false {
				marks[cursor]?.insert(.ancestor)
				guard let parent = try storedParent(of: cursor) else { throw .noIntersection }
				cursor = parent
			}
			if let depth = depths[cursor] { deepest = max(deepest, depth) }
		}
		let chain = depths.sorted { $0.value < $1.value }.map(\.key)
		while updates[chain[deepest]]?.kind != .checkpoint {
			deepest += 1
			guard deepest < chain.count else { throw .notCheckpoint }
		}
		for hash in chain[...deepest] { marks[hash]?.insert(.active) }
		return chain[deepest]
	}
}
