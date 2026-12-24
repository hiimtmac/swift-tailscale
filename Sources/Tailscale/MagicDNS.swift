// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
import Control

/// An authoritative node-name index, replaced with each coherent netmap. Both
/// hits and misses therefore track control updates without a query/TTL cache.
struct MagicDNS {
	private var addressesByName: [String: (ipv4: IPAddress?, ipv6: IPAddress?)] = [:]

	init() {}

	/// `orderedPeers` are the snapshot's peers by ID, for a caller that has them.
	init(
		snapshot: NetmapSnapshot,
		orderedPeers: [Control::Node]? = nil
	) {
		// Go netmap.MagicDNSSuffixOfNodeName derives search names from self,
		// not from arbitrary DNS search domains or the first label of each peer.
		var localName = (snapshot.node?.name ?? "")[...]
		while localName.first == "." { localName.removeFirst() }
		while localName.last == "." { localName.removeLast() }
		// Lowercased like the names it is compared with.
		let suffix = (localName.firstIndex(of: ".").map { localName[localName.index(after: $0)...] } ?? localName)
			.lowercased()
		if let node = snapshot.node { insert(node, suffix: suffix) }
		// Control's ordered peer list is keyed by ID in NetmapSnapshot. Retain
		// deterministic full-snapshot overwrite order for duplicate names.
		let peers = orderedPeers ?? snapshot.peers.values.sorted { $0.id < $1.id }
		for node in peers { insert(node, suffix: suffix) }
		// Go's resolveMagicDNS falls back to DNS.ExtraRecords (service VIP names,
		// for example) after node names, which always win. Go's
		// dialer skips records with an explicit type; its DNS server, like this
		// index, takes A/AAAA records too (difference MD2).
		var extra: [String: (ipv4: IPAddress?, ipv6: IPAddress?)] = [:]
		for record in snapshot.dnsConfig?.extraRecords ?? [] {
			let name: String
			let address: IPAddressText
			switch record {
			case .a(let recordName, let value), .aaaa(let recordName, let value):
				name = Self.canonicalName(recordName)
				address = value
			case .other: continue
			}
			guard !name.isEmpty, addressesByName[name] == nil else { continue }
			// Later records replace earlier ones of the same family, as Go's map does.
			if address.isIPv4 {
				extra[name, default: (nil, nil)].ipv4 = IPAddress(address.address)
			} else {
				extra[name, default: (nil, nil)].ipv6 = IPAddress(address.address)
			}
		}
		addressesByName.merge(extra) { node, _ in node }
	}

	func resolve(
		_ hostname: String,
		family: IPAddressFamily
	) -> IPAddress? {
		guard let addresses = addressesByName[Self.canonicalName(hostname)] else { return nil }
		switch family {
		case .any: return addresses.ipv4 ?? addresses.ipv6
		case .ipv4: return addresses.ipv4
		case .ipv6: return addresses.ipv6
		}
	}

	/// Both of a tailnet name's addresses, or nil when it is not a tailnet name.
	func addresses(_ hostname: String) -> (ipv4: IPAddress?, ipv6: IPAddress?)? {
		addressesByName[Self.canonicalName(hostname)]
	}

	private mutating func insert(
		_ node: Control::Node,
		suffix: String
	) {
		guard !node.name.isEmpty else { return }
		let name = Self.canonicalName(node.name)
		let addresses = (
			ipv4: node.addresses.first(where: { $0.prefix.address.isIPv4 }).map { IPAddress($0.prefix.address) },
			ipv6: node.addresses.first(where: { !$0.prefix.address.isIPv4 }).map { IPAddress($0.prefix.address) }
		)
		addressesByName[name] = addresses
		if !suffix.isEmpty, name.hasSuffix("." + suffix) {
			addressesByName[String(name.dropLast(suffix.count + 1))] = addresses
		}
	}

	private static func canonicalName(_ name: String) -> String {
		// Match tsdial.canonMapKey: one trailing dot, unlike peer(named:)'s
		// Rust metadata lookup, which removes all trailing dots.
		(name.last == "." ? name.dropLast() : name[...]).lowercased()
	}
}
