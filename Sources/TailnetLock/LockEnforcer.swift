// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Control

/// Applies Tailnet Lock to each network map: brings the lock up to date, then
/// removes the peers it does not vouch for.
package struct LockEnforcer: Sendable {
	package enum Outcome: Sendable, Equatable {
		/// The tailnet has no lock, or this node may not take part in it.
		case unlocked
		/// Control says the tailnet is locked, but this node could not get the lock.
		/// Nothing is verified, as in Go.
		case unverified
		case enforced(
			head: AUMHash,
			dropped: [Int64: LockFilter.Rejection],
			isSelfSigned: Bool
		)
	}

	package var store: LockStore
	private var filter = LockFilter()

	package init(store: LockStore = LockStore()) {
		self.store = store
	}

	/// Whether this map needs ``synchronize(with:for:now:)``.
	package func takesPart(in snapshot: NetmapSnapshot) -> Bool {
		if store.authority != nil { return true }
		guard let node = snapshot.node else { return false }
		return node.has(.tailnetLock) || node.capabilities.contains(NodeCapability.tailnetLock.name)
	}

	/// Follows Go's order: a failure is reported, and filtering still uses whatever
	/// lock this node has.
	package mutating func synchronize(
		with control: some LockControl,
		for snapshot: NetmapSnapshot,
		now: Int64
	) async throws(LockSyncError) {
		guard takesPart(in: snapshot) else { return }
		let info = snapshot.tailnetLock
		// Go treats a malformed head as different from its own, which starts a sync.
		let head = info.flatMap { try? AUMHash(text: $0.head) }
		try await store.synchronize(
			isLocked: info.map { !$0.disabled } ?? false,
			head: head,
			with: control,
			now: now
		)
	}

	package mutating func enforce(on snapshot: inout NetmapSnapshot) -> Outcome {
		snapshot.dropFilterAdmittingUnsignedPeers()
		guard let authority = store.authority else {
			let isLocked = snapshot.tailnetLock.map { !$0.disabled } ?? false
			return isLocked && takesPart(in: snapshot) ? .unverified : .unlocked
		}
		let dropped = filter.rejections(
			among: snapshot.peers.lazy.map { id, node in
				LockFilter.Peer(
					id: id,
					nodeKey: node.key,
					signature: node.keySignature?.bytes ?? [],
					isExempt: node.unsignedPeerApiOnly
				)
			},
			by: authority
		)
		snapshot.removePeers(dropped.keys)
		let isSelfSigned =
			snapshot.node.map { node in
				let signature = node.keySignature?.bytes ?? []
				do {
					try authority.authorize(node.key, signature: signature.span)
					return true
				} catch {
					return false
				}
			} ?? true
		return .enforced(head: authority.head, dropped: dropped, isSelfSigned: isSelfSigned)
	}
}
