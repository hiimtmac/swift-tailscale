// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Transport

/// The peers that hold one disco key, as Go v1.106 magicsock keeps them in
/// `peerMap.nodesOfDisco`. Several nodes share a key when one device is shared
/// into a tailnet or a user switches accounts on it, so a disco key alone does
/// not always identify a peer.
///
/// Almost every key has one owner, which is stored inline without an
/// allocation; further owners are kept sorted, so iteration is deterministic.
package struct DiscoKeyOwners: Sendable, Equatable, Sequence {
	private var first: PeerID
	private var others: [PeerID] = []

	package init(_ peer: PeerID) {
		first = peer
	}

	package var count: Int { 1 + others.count }

	/// The owner when exactly one peer holds the key: Go's unambiguous
	/// disco-key fallback. Nil when the key is shared.
	package var sole: PeerID? { others.isEmpty ? first : nil }

	package func contains(_ peer: PeerID) -> Bool {
		first == peer || others.contains(peer)
	}

	package mutating func insert(_ peer: PeerID) {
		guard !contains(peer) else { return }
		if peer.rawValue < first.rawValue {
			others.insert(first, at: 0)
			first = peer
		} else {
			let index = others.firstIndex { $0.rawValue > peer.rawValue } ?? others.endIndex
			others.insert(peer, at: index)
		}
	}

	/// These owners without `peer`, or nil when `peer` was the last one.
	package func removing(_ peer: PeerID) -> DiscoKeyOwners? {
		var owners = self
		if owners.first == peer {
			guard !owners.others.isEmpty else { return nil }
			owners.first = owners.others.removeFirst()
		} else {
			owners.others.removeAll { $0 == peer }
		}
		return owners
	}

	package func makeIterator() -> Iterator {
		Iterator(owners: self)
	}

	package struct Iterator: IteratorProtocol {
		let owners: DiscoKeyOwners
		var position = 0

		package mutating func next() -> PeerID? {
			defer { position += 1 }
			if position == 0 { return owners.first }
			let index = position - 1
			return index < owners.others.count ? owners.others[index] : nil
		}
	}
}
