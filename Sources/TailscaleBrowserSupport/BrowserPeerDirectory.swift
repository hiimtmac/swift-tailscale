// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
import Control
import Keys

struct BrowserDestination: Sendable {
	let peer: Control::Node
	let local: IPAddressText
	let remote: IPAddressText
}

/// Name/address decisions are made from one coherent control snapshot. Existing
/// connections pin the peer key and both addresses, not mutable relay metadata.
struct BrowserPeerDirectory {
	let snapshot: NetmapSnapshot
	private let peerIDsByKey: [NodePublicKey: Int64]
	/// Built once per snapshot: a network-map update checks every open stream,
	/// and rebuilding per lookup cost O(streams × peers).
	private let routes: RouteOwners
	/// Accepted peers by normalized name, also built once per snapshot so a dial
	/// does not sort the peers and normalize every name.
	private let peerIDsByName: [String: NameMatch]

	init(snapshot: NetmapSnapshot) {
		self.snapshot = snapshot
		var ids: [NodePublicKey: Int64] = [:]
		ids.reserveCapacity(snapshot.peers.count)
		for (id, peer) in snapshot.peers where !peer.expired && !peer.isJailed {
			// The dataplane accepts the lowest eligible peer ID for a duplicate key.
			ids[peer.key] = min(id, ids[peer.key] ?? id)
		}
		peerIDsByKey = ids
		// Match the dataplane's longest-prefix routing and insertion order. A
		// name must not select one peer while the packet router selects another.
		var table = Table<NodePublicKey>()
		var names: [String: NameMatch] = [:]
		names.reserveCapacity(ids.count)
		for id in ids.values.sorted() {
			guard let peer = snapshot.peers[id] else { continue }
			for prefix in peer.routes(under: Self.routePolicy) { table.insert(prefix, peer.key) }
			let name = Self.normalizedName(peer.name)
			names[name] = names[name] == nil ? .peer(id) : .ambiguous
		}
		routes = RouteOwners(table: table)
		peerIDsByName = names
	}

	func destination(
		_ host: String,
		family: BrowserAddressFamily
	) throws(BrowserClientError) -> BrowserDestination {
		let name = Self.normalizedName(host)
		let literal: IPAddressText?
		do { literal = try IPAddressText(host) } catch { literal = nil }
		// The host must name exactly one accepted peer, by name or by address.
		var match = peerIDsByName[name]
		if let literal {
			for id in peerIDsByKey.values
			where snapshot.peers[id]?.addresses.contains(where: { $0.ip == literal }) == true {
				match = match.adding(id)
			}
		}
		guard case .peer(let id) = match, let peer = snapshot.peers[id], let local = snapshot.node else {
			throw .peerUnavailable
		}
		let addresses = peer.addresses.map(\.ip).filter { address in
			if let literal, address != literal { return false }
			return
				switch family
			{
			case .automatic: true
			case .ipv4: address.isIPv4
			case .ipv6: !address.isIPv4
			}
		}
		// Preserve the native demo's IPv4 preference when both are available;
		// IPv6-only peers work automatically, and callers can explicitly select v6.
		for remote in addresses.sorted(by: { $0.isIPv4 && !$1.isIPv4 }) {
			guard routeOwner(remote) == peer.key else { continue }
			if let source = local.addresses.first(where: { $0.ip.isIPv4 == remote.isIPv4 }) {
				return BrowserDestination(peer: peer, local: source.ip, remote: remote)
			}
		}
		throw .peerUnavailable
	}

	func contains(_ destination: BrowserDestination) -> Bool {
		guard let peer = peer(for: destination.peer.key), peer.id == destination.peer.id, let local = snapshot.node
		else {
			return false
		}
		return routeOwner(destination.remote) == peer.key
			&& peer.addresses.contains { $0.ip == destination.remote }
			&& local.addresses.contains { $0.ip == destination.local }
	}

	func peer(for key: NodePublicKey) -> Control::Node? {
		guard let id = peerIDsByKey[key] else { return nil }
		return snapshot.peers[id]
	}

	private func routeOwner(_ address: IPAddressText) -> NodePublicKey? {
		routes.table.lookup(address.address)
	}

	/// Browser nodes dial only peers' own addresses: Go's default for js, with
	/// neither subnet nor exit routes (RT1).
	static let routePolicy = PeerRoutePolicy(acceptsSubnetRoutes: false)

	static func normalizedName(_ name: String) -> String {
		(name.last == "." ? String(name.dropLast()) : name).lowercased()
	}

	static func validHostname(_ name: String) -> Bool {
		// RFC 1035 limits: 253-byte names, 63-byte labels of ASCII letters, digits and '-' (45).
		guard !name.isEmpty, name.utf8.count <= 253 else { return false }
		return name.split(separator: ".", omittingEmptySubsequences: false).allSatisfy { label in
			!label.isEmpty && label.utf8.count <= 63 && label.first != "-" && label.last != "-"
				&& label.utf8.allSatisfy {
					(65...90).contains($0) || (97...122).contains($0) || (48...57).contains($0) || $0 == 45
				}
		}
	}
}

/// Shares one immutable table between directory copies, which an escaping
/// lookup closure needs; the table itself is noncopyable.
private final class RouteOwners: Sendable {
	let table: Table<NodePublicKey>

	init(table: consuming Table<NodePublicKey>) {
		self.table = table
	}
}

/// The peers matching a host so far: one peer, or more than one.
private enum NameMatch {
	case peer(Int64)
	case ambiguous
}

extension NameMatch? {
	fileprivate func adding(_ id: Int64) -> NameMatch {
		switch self {
		case nil: .peer(id)
		case .peer(let existing) where existing == id: .peer(id)
		case .peer, .ambiguous: .ambiguous
		}
	}
}
