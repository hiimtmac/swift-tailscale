// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Without a selected exit node, the node resolves tailnet names only.
package import Control

/// Where an exit-node resolver plan sends public names.
package enum ResolverSource: Sendable, Equatable {
	/// The exit node's own resolver, by DoH on its peer API.
	case exitNode
	/// Control's `UseWithExitNode` resolvers, or for an older exit node its
	/// default resolvers.
	case controlResolvers
	/// Control's fallback resolvers, for an older exit node.
	case fallbackResolvers
	/// No resolver: public names cannot be resolved.
	case none
}

/// The resolvers a node uses for names MagicDNS does not answer while an exit
/// node is selected, as Go's `dnsConfigForNetmap` configures them. The host's
/// resolver is never part of it (EX3).
package struct ExitNodeDNSPlan: Sendable {
	/// Resolvers for names that no route covers, in control order.
	package let defaultResolvers: [DNSResolver]
	/// Split-DNS routes by lowercased suffix without a trailing dot. An empty
	/// list is authoritative: the name is answered locally, so a name MagicDNS
	/// does not know does not exist.
	package let routes: [String: [DNSResolver]]
	package let mode: ResolverSource

	/// The plan for `exitNode` in `snapshot`, whose `node` is this node.
	package init(snapshot: NetmapSnapshot, exitNode: Control::Node) {
		// Go programs no DNS while this node's own key is expired.
		guard let local = snapshot.node, !local.expired else {
			(defaultResolvers, routes, mode) = ([], [:], .none)
			return
		}
		let dns = snapshot.dnsConfig ?? DNSConfig()
		var routes: [String: [DNSResolver]] = [:]
		// netmap.MagicDNSSuffix: this node's name without its first label.
		let name = Self.canonical(local.name)
		let suffix = name.firstIndex(of: ".").map { String(name[name.index(after: $0)...]) } ?? ""
		if dns.magicDNS, !suffix.isEmpty {
			// Reverse zones of fd7a:115c:a1e0::/48 and 100.64.0.0/10 (CGNAT), as in Go.
			for root in [suffix, "0.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa"] + (64...127).map({ "\($0).100.in-addr.arpa" }) {
				routes[root] = []
			}
		}
		let addRoutes = { (source: [String: [DNSResolver?]?], exitNodeOnly: Bool) in
			for (suffix, resolvers) in source {
				let key = Self.canonical(suffix)
				guard !key.isEmpty else { continue }
				let all = (resolvers ?? []).compactMap(\.self)
				// Go keeps an empty route in any case (Issue 2706); with an exit
				// node, only resolvers marked for one, dropping a route left empty.
				guard exitNodeOnly, !all.isEmpty else {
					routes[key] = all
					continue
				}
				let kept = all.filter(\.useWithExitNode)
				if !kept.isEmpty { routes[key] = kept }
			}
		}
		var defaults: [DNSResolver]
		let configured = dns.resolvers.compactMap(\.self)
		if let doh = Self.peerAPIDNS(of: exitNode, local: local) {
			let marked = configured.filter(\.useWithExitNode)
			defaults = marked.isEmpty ? [doh] : marked
			mode = marked.isEmpty ? .exitNode : .controlResolvers
			addRoutes(dns.routes, true)
		} else {
			defaults = configured
			addRoutes(dns.routes, false)
			if defaults.isEmpty {
				// An exit node too old to proxy DNS: Go adds control's fallback
				// resolvers, because LAN resolvers are likely unreachable.
				defaults = dns.fallbackResolvers.compactMap(\.self)
				mode = defaults.isEmpty ? .none : .fallbackResolvers
			} else {
				mode = .controlResolvers
			}
		}
		// coverExtraRecords: names control answers itself never leave the node.
		for record in dns.extraRecords {
			let name: String
			switch record {
			case .a(let recordName, _), .aaaa(let recordName, _): name = Self.canonical(recordName)
			case .other: continue
			}
			if !name.isEmpty, Self.route(for: name, in: routes) == nil { routes[name] = [] }
		}
		self.defaultResolvers = defaults
		self.routes = routes
	}

	/// The resolvers for `name`: its most specific route, else the defaults.
	/// An empty result means the name does not exist beyond MagicDNS.
	package func resolvers(for name: String) -> (resolvers: [DNSResolver], routed: Bool) {
		if let routed = Self.route(for: Self.canonical(name), in: routes) { return (routed, true) }
		return (defaultResolvers, false)
	}

	private static func route(for name: String, in routes: [String: [DNSResolver]]) -> [DNSResolver]? {
		var candidate = name[...]
		while true {
			if let resolvers = routes[String(candidate)] { return resolvers }
			guard let dot = candidate.firstIndex(of: ".") else { return nil }
			candidate = candidate[candidate.index(after: dot)...]
		}
	}

	/// Go's `exitNodeCanProxyDNS`: capability version 26 or later, or an
	/// advertised `peerapi-dns-proxy` service, at `peerAPIBase` + `/dns-query`.
	/// A capable peer without a usable peer API port still selects DoH, as in
	/// Go, so lookups fail rather than use another resolver.
	private static func peerAPIDNS(of peer: Control::Node, local: Control::Node) -> DNSResolver? {
		let services = peer.hostInfo.services ?? []
		guard peer.cap.rawValue >= 26 || services.contains(where: { $0.proto == .peerAPIDNSProxy && $0.port >= 1 })
		else { return nil }
		let port4 = services.last(where: { $0.proto == .peerAPI4 })?.port ?? 0
		let port6 = services.last(where: { $0.proto == .peerAPI6 })?.port ?? 0
		let address4 = peer.addresses.first { $0.length == 32 && $0.ip.isIPv4 }?.ip
		let address6 = peer.addresses.first { $0.length == 128 && !$0.ip.isIPv4 }?.ip
		let have4 = local.addresses.contains { $0.length == 32 && $0.ip.isIPv4 }
		let have6 = local.addresses.contains { $0.length == 128 && !$0.ip.isIPv4 }
		// Go's case order: with IPv4 and a peerapi4 port, the IPv4 URL or none
		// (peerAPIURL is empty for a peer without an IPv4 address).
		let base: String =
			if have4, port4 != 0 {
				address4.map { "http://\($0.text):\(port4)" } ?? ""
			} else if have6, port6 != 0 {
				address6.map { "http://[\($0.text)]:\(port6)" } ?? ""
			} else {
				""
			}
		return DNSResolver(addr: .httpWireguard(base + "/dns-query"))
	}

	package static func canonical(_ name: String) -> String {
		var name = name[...]
		while name.last == "." { name.removeLast() }
		return name.lowercased()
	}
}
