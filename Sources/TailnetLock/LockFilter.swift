// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Keys

// Go v1.106.3 `ipn/ipnlocal/tailnet-lock.go`: tkaFilterNetmapLocked, rotationTracker.

/// Finds the peers that a locked tailnet does not vouch for. It remembers each
/// verified signature, so an incremental map verifies only the peers it changed.
package struct LockFilter: Sendable {
	package struct Peer: Sendable {
		package var id: Int64
		package var nodeKey: NodePublicKey
		package var signature: [UInt8]
		/// Control marked the peer as unsigned; it gets no access that needs a signature.
		package var isExempt: Bool

		package init(
			id: Int64,
			nodeKey: NodePublicKey,
			signature: [UInt8],
			isExempt: Bool
		) {
			self.id = id
			self.nodeKey = nodeKey
			self.signature = signature
			self.isExempt = isExempt
		}
	}

	package enum Rejection: Sendable, Equatable {
		case unsigned
		case invalid(TailnetLockError)
		/// Another peer holds a signature that replaced this node key.
		case replacedKey
	}

	private struct Verdict: Sendable {
		let nodeKey: NodePublicKey
		let signature: [UInt8]
		let rejection: Rejection?
		let rotation: NodeKeySignature.Rotation?
	}

	private var head: AUMHash?
	private var verdicts: [Int64: Verdict] = [:]

	package init() {}

	/// The peers to drop, by ID, and why.
	package mutating func rejections(
		among peers: some Sequence<Peer>,
		by authority: Authority
	) -> [Int64: Rejection] {
		// New trusted keys can change every verdict.
		if head != authority.head { verdicts = [:] }
		head = authority.head
		var current: [Int64: Verdict] = [:]
		var rejected: [Int64: Rejection] = [:]
		var rotations = RotationTracker()
		var nodeKeys: [(Int64, NodePublicKey)] = []
		for peer in peers {
			nodeKeys.append((peer.id, peer.nodeKey))
			guard !peer.isExempt else { continue }
			let verdict = verdict(for: peer, by: authority)
			current[peer.id] = verdict
			if let rejection = verdict.rejection { rejected[peer.id] = rejection }
			if let rotation = verdict.rotation { rotations.add(rotation, for: peer.nodeKey) }
		}
		verdicts = current
		let replaced = rotations.replacedKeys()
		for (id, nodeKey) in nodeKeys where rejected[id] == nil && replaced.contains(nodeKey) {
			rejected[id] = .replacedKey
		}
		return rejected
	}

	private func verdict(
		for peer: Peer,
		by authority: Authority
	) -> Verdict {
		if let known = verdicts[peer.id], known.nodeKey == peer.nodeKey, known.signature == peer.signature {
			return known
		}
		var rejection: Rejection?
		var rotation: NodeKeySignature.Rotation?
		if peer.signature.isEmpty {
			rejection = .unsigned
		} else {
			do {
				rotation = try authority.authorize(peer.nodeKey, signature: peer.signature.span)
			} catch {
				rejection = .invalid(error)
			}
		}
		return Verdict(
			nodeKey: peer.nodeKey,
			signature: peer.signature,
			rejection: rejection,
			rotation: rotation
		)
	}
}

/// Collects the node keys that newer signatures replaced. A stolen old key keeps a
/// valid signature, so its replacement is what shows that it is obsolete.
private struct RotationTracker {
	private var replaced: Set<NodePublicKey> = []
	private var chains: [[UInt8]: [(nodeKey: NodePublicKey, length: Int)]] = [:]

	mutating func add(
		_ rotation: NodeKeySignature.Rotation,
		for nodeKey: NodePublicKey
	) {
		replaced.formUnion(rotation.previousNodeKeys)
		// Nodes that joined with one reusable pre-signed auth key share its rotation
		// key, so only a directly signed chain belongs to a single node.
		guard rotation.initial.kind == NodeKeySignature.Kind.direct else { return }
		chains[rotation.initial.wrappingPublicKey ?? [], default: []]
			.append((nodeKey: nodeKey, length: rotation.previousNodeKeys.count))
	}

	func replacedKeys() -> Set<NodePublicKey> {
		var result = replaced
		for claims in chains.values {
			let claims = claims.filter { !result.contains($0.nodeKey) }
			guard let longest = claims.map(\.length).max() else { continue }
			// The longest chain is the newest. Between equals nothing tells which is
			// newer, so none of them is accepted.
			let newest = claims.filter { $0.length == longest }
			for claim in claims where newest.count > 1 || claim.length < longest {
				result.insert(claim.nodeKey)
			}
		}
		return result
	}
}
