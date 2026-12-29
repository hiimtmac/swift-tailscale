// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Keys

// Go v1.106.3 `tka/tka.go`. Go separates the authority from its store; here one
// value owns both, so a rejected batch leaves neither changed.

/// The tailnet's chain of trusted-key updates and the state at its head.
package struct Authority: Sendable {
	private static let maximumIterations = 2000

	package private(set) var updates: [AUMHash: AUM]
	private(set) var children: [AUMHash: [AUMHash]]
	package private(set) var oldestAncestor: AUMHash
	package private(set) var state: LockState
	package private(set) var head: AUMHash

	/// Starts from the checkpoint that control supplied, which this node trusts on
	/// first use: it must be signed by a key that it lists itself.
	package init(bootstrap: AUM) throws(TailnetLockError) {
		guard bootstrap.kind == .checkpoint, let state = bootstrap.state else {
			throw .notCheckpoint
		}
		try bootstrap.verify(in: state, isGenesis: true)
		try self.init(updates: [bootstrap], lastAncestor: bootstrap.hash)
	}

	/// Restores verified updates from storage. `lastAncestor` selects the chain when
	/// storage holds unconnected ones.
	package init(
		updates stored: [AUM],
		lastAncestor: AUMHash?
	) throws(TailnetLockError) {
		updates = [:]
		children = [:]
		for update in stored {
			let hash = update.hash
			guard updates.updateValue(update, forKey: hash) == nil else { continue }
			if let parent = try update.parent { children[parent, default: []].append(hash) }
		}
		oldestAncestor = try Self.activeAncestor(updates, children, last: lastAncestor)
		state = LockState()
		head = oldestAncestor
		state = try state(at: oldestAncestor)
		try advanceToHead()
	}

	private static func activeAncestor(
		_ updates: [AUMHash: AUM],
		_ children: [AUMHash: [AUMHash]],
		last: AUMHash?
	) throws(TailnetLockError) -> AUMHash {
		var ancestors: [AUMHash: Bool] = [:]
		for head in updates.keys where children[head] == nil {
			var cursor = head
			var isActive = false
			var steps = 0
			while let parent = try updates[cursor]?.parent, updates[parent] != nil {
				steps += 1
				guard steps < maximumIterations else { throw .iterationLimit }
				cursor = parent
				if cursor == last { isActive = true }
			}
			ancestors[cursor] = ancestors[cursor] ?? false || isActive || cursor == last
		}
		if ancestors.count == 1, let only = ancestors.first { return only.key }
		guard let active = ancestors.first(where: \.value) else { throw .ambiguousChain }
		return active.key
	}

	/// The state after `hash`, from the nearest checkpoint or genesis before it.
	package func state(at hash: AUMHash) throws(TailnetLockError) -> LockState {
		var path: [AUM] = []
		var cursor = hash
		var state: LockState
		while true {
			guard path.count <= Self.maximumIterations else { throw .iterationLimit }
			guard let update = updates[cursor] else { throw .missingUpdate }
			if update.kind == .checkpoint, let checkpoint = update.state {
				state = checkpoint
				state.lastHash = cursor
				break
			}
			guard let parent = try update.parent else {
				guard update.kind == .noOp || update.kind == .addKey else { throw .notCheckpoint }
				state = try LockState().applying(update)
				break
			}
			path.append(update)
			cursor = parent
		}
		for update in path.reversed() { state = try state.applying(update) }
		return state
	}

	private mutating func advanceToHead() throws(TailnetLockError) {
		if let last = try descendants(of: head, state: &state).last { head = last.hash }
	}

	/// The updates after `hash` on the chain that wins every fork, oldest first.
	/// `state` is the state at `hash`, and becomes the state after the last one.
	func descendants(
		of hash: AUMHash,
		state: inout LockState
	) throws(TailnetLockError) -> [(hash: AUMHash, update: AUM)] {
		var chain: [(hash: AUMHash, update: AUM)] = []
		var cursor = hash
		for _ in 0..<Self.maximumIterations {
			let candidates = (children[cursor] ?? []).compactMap { hash in
				updates[hash].map { (hash, $0) }
			}
			guard let next = Self.preferred(candidates, in: state) else { return chain }
			state = try state.applying(next.1)
			cursor = next.0
			chain.append((hash: next.0, update: next.1))
		}
		throw .iterationLimit
	}

	/// Resolves a fork the same way on every node: most votes, then a key removal,
	/// then the lowest hash.
	private static func preferred(
		_ candidates: [(AUMHash, AUM)],
		in state: LockState
	) -> (AUMHash, AUM)? {
		guard candidates.count > 1 else { return candidates.first }
		return candidates.min { left, right in
			let leftWeight = left.1.weight(in: state)
			let rightWeight = right.1.weight(in: state)
			if leftWeight != rightWeight { return leftWeight > rightWeight }
			let leftRemoves = left.1.kind == .removeKey
			if leftRemoves != (right.1.kind == .removeKey) { return leftRemoves }
			return left.0 < right.0
		}
	}

	/// Verifies and adds updates, ordered oldest first. A failure changes nothing.
	package mutating func inform(_ new: [AUM]) throws(TailnetLockError) {
		guard !new.isEmpty else { throw .emptyUpdate }
		var next = self
		var states = [head: state]
		for update in new {
			let hash = update.hash
			guard next.updates[hash] == nil else { continue }
			guard let parent = try update.parent else { throw .parentMismatch }
			let state = if let known = states[parent] { known } else { try next.state(at: parent) }
			states[parent] = state
			try update.verify(in: state)
			states[hash] = try state.applying(update)
			next.updates[hash] = update
			next.children[parent, default: []].append(hash)
		}
		// A new fork can displace updates already applied, so replay from the oldest.
		next.head = next.oldestAncestor
		next.state = try next.state(at: next.oldestAncestor)
		try next.advanceToHead()
		self = next
	}

	/// Checks that a node key is signed by a currently trusted key. Returns the
	/// earlier keys that a rotation signature replaces.
	@discardableResult
	package func authorize(
		_ nodeKey: NodePublicKey,
		signature: Span<UInt8>
	) throws(TailnetLockError) -> NodeKeySignature.Rotation? {
		let decoded = try NodeKeySignature(serialized: signature)
		guard decoded.kind != NodeKeySignature.Kind.credential else {
			throw .malformedSignature("a credential cannot authorize a node")
		}
		let trusted = try state.key(id: decoded.authorizingKeyID)
		try decoded.verify(nodeKey: NodeKeySignature.binary(nodeKey), trusted: trusted)
		return try decoded.rotation
	}

	/// Forgets updates that nothing kept depends on. `ancestor` must be a
	/// checkpoint on the active chain, so the state at the head does not change.
	mutating func discard(
		_ discarded: Set<AUMHash>,
		advancingTo ancestor: AUMHash
	) {
		updates = updates.filter { !discarded.contains($0.key) }
		children = children.compactMapValues { hashes in
			let kept = hashes.filter { !discarded.contains($0) }
			return kept.isEmpty ? nil : kept
		}
		oldestAncestor = ancestor
	}
}
