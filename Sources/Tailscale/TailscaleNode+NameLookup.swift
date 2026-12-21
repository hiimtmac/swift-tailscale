// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// tailscale.com v1.106.3 tsnet/dns.go (Server.LookupIP, dnsResolver,
// hasConfiguredDNSRoute, userDialResolve): names MagicDNS does not answer go
// through Go's embedded resolver under the current DNS policy, with search
// domains, and to the host resolver only when no route covers them.
import BART
import Control
import DNS
import DNSNative
import NIOCore
import NIOSSL

extension TailscaleNode {
	/// Resolves a name that is not a tailnet node name, as Go's tsnet
	/// `LookupIP` does: through the selected exit node's resolvers when one is
	/// selected (``resolvePublic(_:family:all:)``), otherwise through the split
	/// routes and default resolvers control configures, falling back to the
	/// host's resolver for a name no route covers. Returns the first address of
	/// the preferred family (IPv4), or with `all` the first of each family,
	/// IPv6 first.
	func resolveName(
		_ hostname: String,
		family: IPAddressFamily,
		all: Bool
	) async throws(NodeError) -> [IPAddress] {
		if configuration.preferences.selectedExitNodeID != nil {
			return try await resolvePublic(hostname, family: family, all: all)
		}
		guard let snapshot else { throw .nameNotFound }
		let families: LookupFamilies =
			switch family {
			case .ipv4: .ipv4
			case .ipv6: .ipv6
			case .any: .both
			}
		let addresses = try await lookUpName(
			hostname,
			families: families,
			plan: DNSPlan(snapshot: snapshot),
			searchDomains: NameLookup.searchDomains(in: snapshot),
			cacheKey: nil,
			hostFallback: true
		)
		return try Self.candidates(addresses, family: family, all: all, prefersIPv6: false)
	}

	/// Go's `lookupIP` over `plan`: search candidates in order, A and AAAA in
	/// parallel. With `hostFallback`, a candidate no route covers whose every
	/// query failed goes to the host resolver. With a `cacheKey`, positive
	/// forwarded answers are cached for it.
	func lookUpName(
		_ hostname: String,
		families: LookupFamilies,
		plan: DNSPlan,
		searchDomains: [String],
		cacheKey: String?,
		hostFallback: Bool
	) async throws(NodeError) -> [BART::IPAddress] {
		// The TLS context loads the system trust roots, so only a plan with
		// an https resolver builds it.
		let resolvers = plan.defaultResolvers + plan.routes.values.joined()
		let exchange =
			dnsExchange
			?? NodeDNSExchange(
				node: self,
				tlsContext: NodeDNSExchange.needsTLS(resolvers) ? dohTLSContext() : nil,
				timers: timers
			)
		let hostLookup: (@Sendable (String, LookupFamilies) async -> HostLookupOutcome<NodeError>)?
		if hostFallback {
			let lookup = hostAddressLookup ?? Self.hostAddress
			hostLookup = { name, families in
				// NIO's getaddrinfo path gives one address of either family (MD3).
				guard let address = await lookup(name) else { return .notFound }
				switch families {
				case .both: break
				case .ipv4: guard address.isIPv4 else { return .notFound }
				case .ipv6: guard !address.isIPv4 else { return .notFound }
				}
				return .addresses([address.raw])
			}
		} else {
			hostLookup = nil
		}
		do throws(NameLookupError<NodeError>) {
			return try await NameLookup.lookUp(
				hostname,
				families: families,
				searchDomains: searchDomains,
				query: { name, type in
					await self.query(name, type: type, plan: plan, exchange: exchange, cacheKey: cacheKey)
				},
				hostLookup: hostLookup
			)
		} catch {
			switch error {
			case .notFound: throw .nameNotFound
			case .serverFailure: throw .nameResolutionFailed
			case .failed(let failure): throw failure
			case .cancelled: throw .cancelled
			}
		}
	}

	/// One query as Go's embedded resolver answers it under tsnet: a name in
	/// an authoritative route from MagicDNS (node names and control's extra
	/// records), a forwarded name from its route's resolvers, and an unrouted
	/// name with SERVFAIL. Also reports `HasConfiguredRouteFor`.
	private func query(
		_ name: String,
		type: DNSRecordType,
		plan: DNSPlan,
		exchange: any DNSExchange,
		cacheKey: String?
	) async -> (DNSQueryOutcome<NodeError>, routed: Bool) {
		let routed = plan.hasConfiguredRoute(for: name)
		switch plan.route(for: name) {
		case .local:
			let both = magicDNS.addresses(name)
			guard let address = type == .a ? both?.ipv4 : both?.ipv6 else { return (.notFound, routed) }
			return (.addresses([address.raw]), routed)
		case .unrouted:
			return (.serverFailure, routed)
		case .forward(let resolvers):
			let query: DNSQuery
			do {
				query = try DNSQuery(id: UInt16.random(in: .min ... .max), name: name, type: type)
			} catch {
				// A name DNS cannot carry has no records.
				return (.notFound, routed)
			}
			if let cacheKey, publicAnswers.selection == cacheKey,
				let cached = publicAnswers.address(for: query.name, type: type, now: timers.now())
			{
				return (.addresses([cached.raw]), routed)
			}
			let (outcome, ttl) = await ask(query, resolvers: resolvers, exchange: exchange)
			if let cacheKey, publicAnswers.selection == cacheKey, case .addresses(let found) = outcome,
				let first = found.first
			{
				publicAnswers.insert(IPAddress(first), for: query.name, type: type, ttl: ttl, now: timers.now())
			}
			return (outcome, routed)
		}
	}

	/// Go's `dnsQueryTimeout`: the limit for one forwarded query.
	static let dnsQueryTimeout = Duration.seconds(10)

	/// Races the resolvers as Go's forwarder does (``ForwarderRace``): each
	/// starts at its `ResolverSchedule` delay, well-known numeric ones after
	/// their DoH endpoint. The first reply other than a UDP or TCP SERVFAIL or
	/// REFUSED wins and is classified as tsnet's `parseResponse` does; a held
	/// SERVFAIL or REFUSED is a server failure, and a race past
	/// ``dnsQueryTimeout`` fails with `timedOut`. Returns the answer's lowest
	/// TTL along with it.
	private func ask(
		_ query: DNSQuery,
		resolvers: [DNSResolver],
		exchange: any DNSExchange
	) async -> (DNSQueryOutcome<NodeError>, ttl: UInt32) {
		let schedule = ResolverSchedule.withDelays(resolvers)
		let timers = timers
		let outcome: ForwarderOutcome<NodeError>
		do throws(NodeError) {
			outcome = try await timers.withTimeout(Self.dnsQueryTimeout) { () async throws(NodeError) in
				let outcome = await ForwarderRace.run(schedule, now: timers.now, sleep: timers.sleep) {
					resolver async throws(NodeError) in
					try await exchange.exchange(query, with: resolver)
				}
				guard !Task.isCancelled else { throw NodeError.cancelled }
				return outcome
			}
		} catch {
			return (.failure(error), 0)
		}
		switch outcome {
		// Go's forwarder delivers the held reply once every resolver failed.
		case .held: return (.serverFailure, 0)
		case .failed(let error): return (.failure(error ?? .nameResolutionFailed), 0)
		case .answer(let reply):
			switch NameLookup.classify(reply, for: query) {
			case .addresses(let addresses): return (.addresses(addresses), reply.addresses(for: query).ttl)
			case .notFound: return (.notFound, 0)
			case .serverFailure: return (.serverFailure, 0)
			case .failure: return (.failure(.nameResolutionFailed), 0)
			}
		}
	}

	/// The first address of each family in `addresses` that `family`
	/// accepts, IPv6 first, with `all`; otherwise the first of the preferred
	/// family, or of the other one.
	static func candidates(
		_ addresses: [BART::IPAddress],
		family: IPAddressFamily,
		all: Bool,
		prefersIPv6: Bool
	) throws(NodeError) -> [IPAddress] {
		let found = addresses.map(IPAddress.init).filter(family.accepts)
		let ipv4 = found.first(where: \.isIPv4)
		let ipv6 = found.first { !$0.isIPv4 }
		// Go's netx.RaceDial interleaves IPv6 first.
		let candidates = all ? [ipv6, ipv4] : [prefersIPv6 ? ipv6 ?? ipv4 : ipv4 ?? ipv6]
		let result = candidates.compactMap(\.self)
		guard !result.isEmpty else { throw .nameNotFound }
		return result
	}

	/// The host resolver's address for `name` (MD3: one address, of whichever
	/// family the host lists first).
	@Sendable
	static func hostAddress(_ name: String) async -> IPAddress? {
		guard let text = await HostDNS.firstAddress(of: name)?.ipAddress else { return nil }
		// A scoped IPv6 address is not a usable destination; an IPv4-mapped
		// one is unmapped, as Go's hostLookup does.
		return try? IPAddress(text).unmapped
	}

	/// Replaces the host resolver in tests.
	func useHostAddressLookup(_ lookup: @escaping @Sendable (String) async -> IPAddress?) {
		hostAddressLookup = lookup
	}

	func dohTLSContext() -> NIOSSLContext? {
		if let dohContext { return dohContext }
		// Without a TLS context (no usable system trust), https resolvers fail
		// their lookups with nameResolutionFailed; others still work.
		dohContext = try? NIOSSLContext(configuration: .makeClientConfiguration())
		return dohContext
	}

	func useDNSExchange(_ exchange: any DNSExchange) {
		dnsExchange = exchange
	}

	/// Go's `UseNetstackForIP` (`LocalBackend.PeerForIP`): whether a resolver
	/// at `address` is reached over this node's tailnet sockets rather than
	/// the host's. Every address is while an exit node is selected (EX2);
	/// otherwise those of tailnet nodes, this one included, and of accepted
	/// subnet routes.
	func reachesOverTailnet(_ address: IPAddress) -> Bool {
		configuration.preferences.selectedExitNodeID != nil || !usesDefaultRoute(address)
	}

	/// This node's tailnet address of `remote`'s family, for a resolver socket.
	func localAddress(for remote: IPAddress) async throws(NodeError) -> IPAddress {
		let local = try await selfNode()
		guard let address = remote.isIPv4 ? local.ipv4Address : local.ipv6Address else { throw .unaddressable }
		return address
	}
}
