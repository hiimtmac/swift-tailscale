// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import BART
import Compatibility
package import Control
import Dataplane
package import Keys
package import Transport

/// Stable identities and secondary indexes. As in Rust, indexed node keys and
/// addresses must be unique; bare hostnames and accepted routes may overlap.
/// Disco keys may be shared by several peers, as Go's `nodesOfDisco` allows.
package struct PeerDatabase: ~Copyable, Sendable {
	private var rows: [PeerID: PeerNode] = [:]
	private var stableIDs: [String: PeerID] = [:]
	private var controlIDs: [Int64: PeerID] = [:]
	private var keys: [PeerIndexKey<Keys::Node>: PeerID] = [:]
	private var discoKeys: [PeerIndexKey<Keys::Disco>: DiscoKeyOwners] = [:]
	/// Each peer's control and TSMP-learned disco keys (DX6).
	private var discoState: [PeerID: PeerDiscoKeys] = [:]
	/// The key each source last indexed for a peer. Go updates `nodesOfDisco`
	/// incrementally: a source's new key replaces that source's old key, and
	/// removing a key removes it for the peer whichever source added it, so a
	/// TSMP key that a control rotation retires is kept but no longer indexed.
	private var indexedDisco: [PeerID: (control: DiscoPublicKey?, tsmp: DiscoPublicKey?)] = [:]
	private var names: [String: PeerID] = [:]
	private var addresses = Table<PeerID>()
	private var routes = Table<[PeerID]>()
	private var nextID: UInt32 = 0

	package init() {}

	package var isEmpty: Bool { rows.isEmpty }
	package var count: Int { rows.count }
	var indexCount: Int {
		stableIDs.count + controlIDs.count + keys.count + discoKeys.count + names.count
			+ addresses.count + routes.count
	}

	package func lookup(_ field: PeerIndex) -> PeerID? {
		switch field {
		case .id(let id): rows[id] == nil ? nil : id
		case .stableID(let value): stableIDs[value]
		case .controlID(let value): controlIDs[value]
		case .nodeKey(let value): keys[PeerIndexKey(value)]
		// Only an unambiguous owner; see `owners(ofDiscoKey:)` for shared keys.
		case .discoKey(let value): discoKeys[PeerIndexKey(value)]?.sole
		case .name(let value): names[value]
		case .address(let value): addresses.lookup(value)
		}
	}

	package func get(_ field: PeerIndex) -> (id: PeerID, node: Control::Node)? {
		guard let id = lookup(field), let peer = rows[id] else { return nil }
		return (id, peer.node)
	}

	/// Every peer that holds `key`, or nil when no configured peer does.
	package func owners(ofDiscoKey key: DiscoPublicKey) -> DiscoKeyOwners? {
		discoKeys[PeerIndexKey(key)]
	}

	/// Whether any configured peer holds `key` (Go's `knownPeerDiscoKey`).
	package func isKnown(discoKey key: DiscoPublicKey) -> Bool {
		discoKeys[PeerIndexKey(key)] != nil
	}

	/// The active Disco identity used to prepare probes and CallMeMaybe: control's
	/// key, or the one the peer advertised over TSMP (DX6). Reads the small key
	/// state, not the whole row, which measured 15x slower (peer.discoKey128).
	package func discoKey(for peer: PeerID) -> DiscoPublicKey? {
		discoState[peer]?.active
	}

	package func discoKeys(for peer: PeerID) -> PeerDiscoKeys? {
		discoState[peer]
	}

	/// Applies a disco key the peer advertised over TSMP (Go's
	/// `HandleDiscoKeyAdvertisement`) and reports whether the active key changed.
	/// As in Go, the key may be one another peer also holds.
	@discardableResult
	package mutating func learnTSMPDiscoKey(
		_ key: DiscoPublicKey,
		for peer: PeerID
	) -> Bool {
		// Go returns early when the TSMP key is unchanged, whether or not it is active.
		guard !key.isLowOrderX25519, let node = rows[peer], node.discoKey?.isLowOrderX25519 != true,
			discoState[peer]?.tsmp != key
		else { return false }
		let switched = updateDiscoState(of: peer) { $0.updateTSMP(key) }
		index(key, for: peer, fromTSMP: true)
		return switched
	}

	/// Records an authenticated disco message signed with `key`, making it the
	/// active key if it is the peer's inactive one (Go's
	/// `checkAndUpdateDiscoKey`). Returns whether the active key switched.
	@discardableResult
	package mutating func sawDiscoKey(
		_ key: DiscoPublicKey,
		for peer: PeerID
	) -> Bool {
		updateDiscoState(of: peer) { $0.saw(key).switched }
	}

	/// Changes one peer's disco keys. Returns whether the active key changed.
	@discardableResult
	private mutating func updateDiscoState(
		of peer: PeerID,
		_ change: (inout PeerDiscoKeys) -> Bool
	) -> Bool {
		var state = discoState[peer] ?? PeerDiscoKeys()
		let before = state
		guard change(&state) else { return false }
		discoState[peer] = state.hasKeys ? state : nil
		return before.active != state.active
	}

	/// Go's `peerMap.upsertEndpoint`: indexes `key` (nil for none) as the
	/// source's key for `peer` and removes the source's previous key. As in Go
	/// (`TestUpsertPeerControlRotationAfterTSMP`), the previous key stops
	/// mapping to `peer` even when the other source still holds it.
	///
	/// Keeping the retired key indexed because TSMP still names it would let
	/// a late or replayed message under that key keep reaching `peer` after
	/// control has moved on.
	private mutating func index(
		_ key: DiscoPublicKey?,
		for peer: PeerID,
		fromTSMP: Bool
	) {
		var indexed = indexedDisco[peer] ?? (nil, nil)
		let old = fromTSMP ? indexed.tsmp : indexed.control
		guard old != key else { return }
		if let old { removeDiscoOwner(peer, of: old) }
		if let key { discoKeys[PeerIndexKey(key), default: DiscoKeyOwners(peer)].insert(peer) }
		if fromTSMP { indexed.tsmp = key } else { indexed.control = key }
		indexedDisco[peer] = indexed.control == nil && indexed.tsmp == nil ? nil : indexed
	}

	/// Go's `cleanFromNodesOfDisco` for both of a peer's keys.
	private mutating func unindexDisco(of peer: PeerID) {
		guard let indexed = indexedDisco.removeValue(forKey: peer) else { return }
		for key in [indexed.control, indexed.tsmp] {
			if let key { removeDiscoOwner(peer, of: key) }
		}
	}

	private mutating func removeDiscoOwner(
		_ peer: PeerID,
		of key: DiscoPublicKey
	) {
		let index = PeerIndexKey(key)
		discoKeys[index] = discoKeys[index]?.removing(peer)
	}

	/// Peers owning the most-specific route that contains `prefix`. Coverage is
	/// checked: the reference's prefix lookup could return a non-covering route (P1).
	package func peers(accepting prefix: IPPrefix) -> [(id: PeerID, node: Control::Node)] {
		(routes.lookupCoveringPrefix(prefix)?.value ?? []).compactMap { id in
			rows[id].map { (id, $0.node) }
		}
	}

	/// Peers owning the most-specific route that covers `address`.
	package func peers(routingTo address: IPAddress) -> [(id: PeerID, node: Control::Node)] {
		(routes.lookup(address) ?? []).compactMap { id in
			rows[id].map { (id, $0.node) }
		}
	}

	/// Whether the peer with this node's stable ID already holds exactly this node.
	package func holds(_ node: Control::Node) -> Bool {
		guard let id = stableIDs[node.stableId] else { return false }
		return rows[id]?.node == node
	}

	package func forEachPeer(_ body: (PeerID, PeerNode) -> Void) {
		for (id, node) in rows { body(id, node) }
	}

	@discardableResult
	package mutating func upsert(_ node: Control::Node) -> PeerID {
		upsert(PeerNode(node))
	}

	@discardableResult
	package mutating func upsert(_ new: borrowing PeerNode) -> PeerID {
		let node = new.node
		let id: PeerID
		if let existing = stableIDs[node.stableId] {
			id = existing
		} else {
			id = PeerID(nextID)
			nextID += 1
		}
		let old = rows[id]
		Self.update(&stableIDs, old: old?.node.stableId, new: node.stableId, id: id)
		Self.update(&controlIDs, old: old?.node.id, new: node.id, id: id)
		Self.update(&keys, old: old.map { PeerIndexKey($0.node.key) }, new: PeerIndexKey(node.key), id: id)
		let controlDiscoKey = new.discoKey
		if controlDiscoKey?.isLowOrderX25519 == true {
			// DX8: Withdraw both discovery identities. Routing still owns the WireGuard peer.
			discoState.removeValue(forKey: id)
			unindexDisco(of: id)
		} else {
			updateDiscoState(of: id) { $0.updateControl(controlDiscoKey) }
			index(controlDiscoKey, for: id, fromTSMP: false)
		}

		if old?.hostname != new.hostname || old?.fqdn != new.fqdn {
			if let old { removeNames(old, id: id) }
			names[new.hostname] = id
			if let fqdn = new.fqdn { names[fqdn] = id }
		}
		if old?.node.addresses != node.addresses {
			if let old { removeAddresses(old, id: id) }
			for prefix in node.addresses { addresses.insert(prefix.prefix, id) }
		}
		if old?.acceptedRoutes != new.acceptedRoutes {
			if let old { removeRoutes(old, id: id) }
			for route in new.acceptedRoutes {
				routes.modify(route) { value in
					if var value {
						value.value.append(id)
						return .noop
					}
					return .insert([id])
				}
			}
		}
		rows[id] = copy new
		return id
	}

	@discardableResult
	package mutating func remove(_ field: PeerIndex) -> (id: PeerID, node: Control::Node)? {
		guard let id = lookup(field), let old = rows.removeValue(forKey: id) else { return nil }
		stableIDs.removeValue(forKey: old.node.stableId)
		controlIDs.removeValue(forKey: old.node.id)
		keys.removeValue(forKey: PeerIndexKey(old.node.key))
		discoState.removeValue(forKey: id)
		unindexDisco(of: id)
		removeAddresses(old, id: id)
		removeNames(old, id: id)
		removeRoutes(old, id: id)
		return (id, old.node)
	}

	package mutating func retain(_ predicate: (PeerID, Control::Node) -> Bool) {
		let removed = rows.compactMap { id, peer in predicate(id, peer.node) ? nil : id }
		for id in removed { remove(.id(id)) }
	}

	private mutating func removeNames(
		_ old: PeerNode,
		id: PeerID
	) {
		if names[old.hostname] == id { names.removeValue(forKey: old.hostname) }
		if let fqdn = old.fqdn, names[fqdn] == id { names.removeValue(forKey: fqdn) }
	}

	/// An address can move to a peer processed earlier in the same netmap; keep
	/// the new owner's entry, as `update(_:old:new:id:)` does for keys.
	private mutating func removeAddresses(
		_ old: PeerNode,
		id: PeerID
	) {
		for prefix in old.node.addresses where addresses.lookupPrefixExact(prefix.prefix) == id {
			addresses.remove(prefix.prefix)
		}
	}

	private mutating func removeRoutes(
		_ old: PeerNode,
		id: PeerID
	) {
		for prefix in old.acceptedRoutes {
			routes.modify(prefix) { value in
				guard var value else { return .noop }
				value.value.removeAll { $0 == id }
				return value.value.isEmpty ? .remove : .noop
			}
		}
	}
}

extension PeerDatabase {
	private static func update<Key: Hashable>(
		_ index: inout [Key: PeerID],
		old: Key?,
		new: Key?,
		id: PeerID
	) {
		guard old != new else { return }
		// A key can move between peers within one update; never drop the new owner's entry.
		if let old, index[old] == id { index.removeValue(forKey: old) }
		if let new { index[new] = id }
	}
}
