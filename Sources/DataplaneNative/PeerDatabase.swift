// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import BART
import Compatibility
package import Control
import Dataplane
package import Keys
package import Transport

/// Stable identities and secondary indexes. As in Rust, indexed keys and
/// addresses must be unique; bare hostnames and accepted routes may overlap.
package struct PeerDatabase: ~Copyable, Sendable {
	private var rows: [PeerID: PeerNode] = [:]
	private var stableIDs: [String: PeerID] = [:]
	private var controlIDs: [Int64: PeerID] = [:]
	private var keys: [PeerIndexKey<Keys::Node>: PeerID] = [:]
	private var discoKeys: [PeerIndexKey<Keys::Disco>: PeerID] = [:]
	/// Each peer's control and TSMP-learned disco keys (DX6); both are indexed.
	private var discoState: [PeerID: PeerDiscoKeys] = [:]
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
		case .discoKey(let value): discoKeys[PeerIndexKey(value)]
		case .name(let value): names[value]
		case .address(let value): addresses.lookup(value)
		}
	}

	package func get(_ field: PeerIndex) -> (id: PeerID, node: Control::Node)? {
		guard let id = lookup(field), let peer = rows[id] else { return nil }
		return (id, peer.node)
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
	/// A key another peer already uses is ignored: disco keys stay unique.
	@discardableResult
	package mutating func learnTSMPDiscoKey(
		_ key: DiscoPublicKey,
		for peer: PeerID
	) -> Bool {
		guard !key.isLowOrderX25519, let node = rows[peer], node.discoKey?.isLowOrderX25519 != true,
			discoKeys[PeerIndexKey(key)].map({ $0 == peer }) ?? true
		else { return false }
		return updateDiscoState(of: peer) { $0.updateTSMP(key) }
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

	/// Changes one peer's disco keys and keeps the key index in step. Returns
	/// whether the active key changed.
	@discardableResult
	private mutating func updateDiscoState(
		of peer: PeerID,
		_ change: (inout PeerDiscoKeys) -> Bool
	) -> Bool {
		var state = discoState[peer] ?? PeerDiscoKeys()
		let before = state
		guard change(&state) else { return false }
		for key in before.known where !state.known.contains(key) && discoKeys[PeerIndexKey(key)] == peer {
			discoKeys.removeValue(forKey: PeerIndexKey(key))
		}
		for key in state.known { discoKeys[PeerIndexKey(key)] = peer }
		discoState[peer] = state.known.isEmpty ? nil : state
		return before.active != state.active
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
		updateDiscoState(of: id) { state in
			if controlDiscoKey?.isLowOrderX25519 == true {
				// DX8: Withdraw both discovery identities. Routing still owns the WireGuard peer.
				state = PeerDiscoKeys()
				return true
			}
			return state.updateControl(controlDiscoKey)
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
		for key in discoState.removeValue(forKey: id)?.known ?? [] where discoKeys[PeerIndexKey(key)] == id {
			discoKeys.removeValue(forKey: PeerIndexKey(key))
		}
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
