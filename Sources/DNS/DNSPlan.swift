// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Control

/// Where a plan's default resolvers come from.
package enum ResolverSource: Sendable, Equatable {
	/// The selected exit node's own resolver, by DoH on its peer API.
	case exitNode
	/// A WireGuard-only exit node's advertised resolvers, used when control
	/// configures no default resolvers.
	case wireGuardExitNode
	/// Control's default resolvers or, with an exit node that proxies DNS,
	/// those marked `UseWithExitNode`.
	case controlResolvers
	/// Control's fallback resolvers, for an exit node that resolves nothing
	/// itself.
	case fallbackResolvers
	/// No default resolver.
	case none
}

/// Where a plan sends one name.
package enum DNSRoute: Sendable, Equatable {
	/// The node answers the name itself: an empty route makes it authoritative
	/// (Go's resolver answers NXDOMAIN for a name it has no record for).
	case local
	/// The resolvers of the most specific route with resolvers, or the
	/// defaults.
	case forward([DNSResolver])
	/// No route covers the name; Go's forwarder answers SERVFAIL.
	case unrouted
}

/// Control's DNS policy for this node, as Go's `dnsConfigForNetmap` builds
/// the `dns.Config`, with or without a selected exit node.
///
/// ``route(for:)`` and ``hasConfiguredRoute(for:)`` read it as Go's embedded
/// resolver does under tsnet's no-op OS configurator: names inside an empty
/// route are local, other names go to the most specific route with resolvers,
/// then to the default resolvers, which form the root route. Without defaults
/// there is no root route, because tsnet has no OS resolver to read. Name
/// matching is case-insensitive for route keys as well as names (Go lowercases
/// only the queried name).
package struct DNSPlan: Sendable, Equatable {
	/// Go's `CorpDNS` preference. tsnet keeps Go's default, true.
	package let acceptDNS: Bool
	/// Resolvers for names no route covers, in control order.
	package let defaultResolvers: [DNSResolver]
	/// Routes by canonical suffix (``fqdn(_:)``; the root is the empty
	/// string). An empty list is authoritative (Go issue 2706).
	package let routes: [String: [DNSResolver]]
	/// Control's valid search domains in order, canonical.
	package let searchDomains: [String]
	package let mode: ResolverSource

	/// The plan for `snapshot`, whose `node` is this node, with the exit node
	/// `exitNodeID` selected (a stable node ID) or none.
	package init(snapshot: NetmapSnapshot, exitNodeID: String? = nil, acceptDNS: Bool = true) {
		self.acceptDNS = acceptDNS
		// Go programs no DNS while this node's own key is expired.
		guard snapshot.node?.expired != true, acceptDNS else {
			(defaultResolvers, routes, searchDomains, mode) = ([], [:], [], .none)
			return
		}
		let dns = snapshot.dnsConfig ?? DNSConfig()
		self.searchDomains = dns.searchDomains.compactMap(Self.fqdn)
		var routes: [String: [DNSResolver]] = [:]
		// netmap.MagicDNSSuffix: this node's name without its first label.
		let name = Self.fqdn(snapshot.node?.name ?? "") ?? ""
		let suffix = name.firstIndex(of: ".").map { String(name[name.index(after: $0)...]) } ?? ""
		if dns.magicDNS, !suffix.isEmpty {
			// Reverse zones of fd7a:115c:a1e0::/48 and 100.64.0.0/10 (CGNAT), as in Go.
			for root in [suffix, "0.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa"] + (64...127).map({ "\($0).100.in-addr.arpa" }) {
				routes[root] = []
			}
		}
		let addRoutes = { (source: [String: [DNSResolver?]?], exitNodeOnly: Bool) in
			for (suffix, resolvers) in source {
				// Go drops a suffix that is not a valid name.
				guard let key = Self.fqdn(suffix) else { continue }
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
		let exitNode = exitNodeID.flatMap { id in snapshot.peers.values.first { $0.stableId == id } }
		let configured = dns.resolvers.compactMap(\.self)
		var defaults: [DNSResolver]
		var mode = ResolverSource.none
		if let exitNode, let doh = Self.peerAPIDNS(of: exitNode, local: snapshot.node) {
			let marked = configured.filter(\.useWithExitNode)
			defaults = marked.isEmpty ? [doh] : marked
			mode = marked.isEmpty ? .exitNode : .controlResolvers
			addRoutes(dns.routes, true)
		} else {
			defaults = configured
			if !defaults.isEmpty {
				mode = .controlResolvers
			} else if let exitNode, exitNode.isWireguardOnly, !exitNode.exitNodeDNSResolvers.isEmpty {
				defaults = exitNode.exitNodeDNSResolvers
				mode = .wireGuardExitNode
			}
			addRoutes(dns.routes, false)
			if defaults.isEmpty, exitNodeID != nil {
				// An exit node too old to proxy DNS: Go adds control's fallback
				// resolvers, because LAN resolvers are likely unreachable.
				defaults = dns.fallbackResolvers.compactMap(\.self)
				if !defaults.isEmpty { mode = .fallbackResolvers }
			}
		}
		// coverExtraRecords: names control answers itself never leave the node.
		for record in dns.extraRecords {
			let recordName: String
			switch record {
			case .a(let name, _), .aaaa(let name, _): recordName = name
			case .other: continue
			}
			if let key = Self.fqdn(recordName), !Self.suffixes(of: key).contains(where: { routes[$0] != nil }) {
				routes[key] = []
			}
		}
		self.defaultResolvers = defaults
		self.routes = routes
		self.mode = mode
	}

	/// Where Go's resolver sends `name`. A name that is not a valid DNS name
	/// is local: it never leaves the node.
	package func route(for name: String) -> DNSRoute {
		guard let name = Self.fqdn(name) else { return .local }
		var forward: [DNSResolver]?
		// Any empty route containing the name makes it local, however specific
		// a route with resolvers is (Go's resolveLocal runs before forwarding).
		for suffix in Self.suffixes(of: name) {
			guard let resolvers = entry(suffix) else { continue }
			if resolvers.isEmpty { return .local }
			if forward == nil { forward = resolvers }
		}
		return forward.map(DNSRoute.forward) ?? .unrouted
	}

	/// The route for exactly `suffix`. Go's DNS manager makes the defaults the
	/// root route, replacing control's root route unless that is empty: an
	/// empty route stays a local domain, which takes precedence.
	private func entry(_ suffix: String) -> [DNSResolver]? {
		let route = routes[suffix]
		guard suffix.isEmpty, !defaultResolvers.isEmpty, route?.isEmpty != true else { return route }
		return defaultResolvers
	}

	/// Go's `HasConfiguredRouteFor`: whether a route with resolvers, or the
	/// default resolvers' root route, covers `name`. Routed names never fall
	/// back to the host's resolver.
	package func hasConfiguredRoute(for name: String) -> Bool {
		if !defaultResolvers.isEmpty { return true }
		guard let name = Self.fqdn(name) else { return false }
		return Self.suffixes(of: name).contains { routes[$0]?.isEmpty == false }
	}

	/// `name` and each parent, ending with the root, the empty string.
	private static func suffixes(of name: String) -> [String] {
		var result = [name]
		var candidate = name[...]
		while let dot = candidate.firstIndex(of: ".") {
			candidate = candidate[candidate.index(after: dot)...]
			result.append(String(candidate))
		}
		if !name.isEmpty { result.append("") }
		return result
	}

	/// Go's `exitNodeCanProxyDNS`: capability version 26 or later, or an
	/// advertised `peerapi-dns-proxy` service, at `peerAPIBase` + `/dns-query`.
	/// A capable peer without a usable peer API port still selects DoH, as in
	/// Go, so lookups fail rather than use another resolver.
	private static func peerAPIDNS(of peer: Control::Node, local: Control::Node?) -> DNSResolver? {
		let services = peer.hostInfo.services ?? []
		guard peer.cap.rawValue >= 26 || services.contains(where: { $0.proto == .peerAPIDNSProxy && $0.port >= 1 })
		else { return nil }
		let port4 = services.last(where: { $0.proto == .peerAPI4 })?.port ?? 0
		let port6 = services.last(where: { $0.proto == .peerAPI6 })?.port ?? 0
		let address4 = peer.addresses.first { $0.length == 32 && $0.ip.isIPv4 }?.ip
		let address6 = peer.addresses.first { $0.length == 128 && !$0.ip.isIPv4 }?.ip
		let addresses = local?.addresses ?? []
		let have4 = addresses.contains { $0.length == 32 && $0.ip.isIPv4 }
		let have6 = addresses.contains { $0.length == 128 && !$0.ip.isIPv4 }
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

	/// ``DNSName/validated(_:)``, lowercased: the form route keys, search
	/// domains and matched names take.
	package static func fqdn(_ name: String) -> String? {
		DNSName.validated(name)?.lowercased()
	}
}
