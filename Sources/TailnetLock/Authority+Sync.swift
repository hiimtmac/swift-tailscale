// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Go v1.106.3 `tka/sync.go`.

/// Summarizes one side's chain, so the other side can find what it is missing.
package struct LockOffer: Sendable, Equatable {
	package var head: AUMHash
	/// Known ancestors, newest first. The last is the oldest update held.
	package var ancestors: [AUMHash]

	package init(
		head: AUMHash,
		ancestors: [AUMHash]
	) {
		self.head = head
		self.ancestors = ancestors
	}
}

extension Authority {
	/// How far back an offer looks for checkpoints and for the other side's head.
	private static let maximumOfferDepth = 1000

	/// The head, the checkpoints near it and the oldest update.
	package var offer: LockOffer {
		var offer = LockOffer(head: head, ancestors: [])
		for (hash, update) in recentChain {
			if hash == oldestAncestor { break }
			if update.kind == .checkpoint { offer.ancestors.append(hash) }
		}
		offer.ancestors.append(oldestAncestor)
		return offer
	}

	/// The active chain from the head backwards, at most ``maximumOfferDepth`` long.
	private var recentChain: [(AUMHash, AUM)] {
		var chain: [(AUMHash, AUM)] = []
		var cursor = head
		while chain.count < Self.maximumOfferDepth, let update = updates[cursor] {
			chain.append((cursor, update))
			// Stored updates were verified, which includes their parent's length.
			guard let parent = try? update.parent else { break }
			cursor = parent
		}
		return chain
	}

	/// The updates that the sender of `remote` may lack, oldest first.
	package func missingUpdates(for remote: LockOffer) throws(TailnetLockError) -> [AUM] {
		guard remote.head != head else { return [] }
		// The other side's head is on this chain: send everything after it.
		if updates[remote.head] != nil, recentChain.contains(where: { $0.0 == remote.head }) {
			var state = try state(at: remote.head)
			return try descendants(of: remote.head, state: &state).map(\.update)
		}
		// Otherwise start from the newest ancestor that both sides have.
		var tried: Set<AUMHash> = []
		for ancestor in remote.ancestors where tried.insert(ancestor).inserted {
			var state: LockState
			do {
				state = try self.state(at: ancestor)
			} catch .missingUpdate {
				continue
			}
			let chain = try descendants(of: ancestor, state: &state)
			if ancestor == head || chain.contains(where: { $0.hash == head }) { return chain.map(\.update) }
		}
		throw .noIntersection
	}
}
