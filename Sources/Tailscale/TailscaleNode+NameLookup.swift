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
	/// selected, otherwise through the split routes and default resolvers
	/// control configures, falling back to the host's resolver for a name no
	/// route covers. Returns the first address of the preferred family (IPv4),
	/// or with `all` the first of each family, IPv6 first.
	///
	/// A lookup that a policy change overtakes (another exit node, a logout,
	/// new resolvers) stops and starts again under the new policy, so an answer
	/// or failure of the old one is never returned. Each start looks among the
	/// tailnet's names first: the map that changed the policy may have added this
	/// one, and a tailnet name never leaves the node, even in a family it lacks.
	func resolveName(
		_ hostname: String,
		family: IPAddressFamily,
		all: Bool
	) async throws(NodeError) -> [IPAddress] {
		for _ in 0..<3 {
			if let addresses = tailnetAddresses(hostname, family: family) { return addresses }
			let revision = dnsRevision
			do throws(NodeError) {
				let addresses = try await untilDNSPolicyChanges(from: revision) { () async throws(NodeError) in
					try await self.resolveName(hostname, family: family, all: all, revision: revision)
				}
				// The policy can also change after the answer, on its way here.
				if let addresses, revision == dnsRevision { return addresses }
			} catch {
				guard revision != dnsRevision, error != .cancelled else { throw error }
			}
		}
		throw configuration.preferences.selectedExitNodeID != nil
			? .exitNodeUnavailable(.notInNetworkMap) : .nameResolutionFailed
	}

	/// One attempt under the policy of `revision`, or nil when a change overtook
	/// it. The revision is checked in the same actor step as the choice between
	/// exit-node and split resolution, so a selection made before this child task
	/// started cannot leave a lookup with the host fallback of the old policy.
	func resolveName(
		_ hostname: String,
		family: IPAddressFamily,
		all: Bool,
		revision: UInt64
	) async throws(NodeError) -> [IPAddress]? {
		guard revision == dnsRevision else { return nil }
		return configuration.preferences.selectedExitNodeID != nil
			? try await resolvePublic(hostname, family: family, all: all, revision: revision)
			: try await resolveSplit(hostname, family: family, all: all, revision: revision)
	}

	/// `body`, or nil once the policy of `revision` is replaced, which cancels
	/// it: a resolver of the old policy may never answer.
	private func untilDNSPolicyChanges(
		from revision: UInt64,
		_ body: @escaping @Sendable () async throws(NodeError) -> [IPAddress]?
	) async throws(NodeError) -> [IPAddress]? {
		let outcome = await withTaskGroup(of: Result<[IPAddress]?, NodeError>.self) { group in
			defer { group.cancelAll() }
			group.addTask {
				do throws(NodeError) { return try await .success(body()) } catch { return .failure(error) }
			}
			group.addTask {
				await self.waitForDNSPolicyChange(from: revision)
				return .success(nil)
			}
			return await group.next()!
		}
		guard !Task.isCancelled else { throw .cancelled }
		return try outcome.get()
	}

	private func waitForDNSPolicyChange(from revision: UInt64) async {
		guard revision == dnsRevision, !Task.isCancelled else { return }
		let id = allocateID()
		let (stream, continuation) = AsyncStream<Void>.makeStream()
		dnsWaiters[id] = continuation
		defer { dnsWaiters.removeValue(forKey: id) }
		for await _ in stream {}
	}

	/// Resolution without an exit node. Nil when a policy change overtook it.
	private func resolveSplit(
		_ hostname: String,
		family: IPAddressFamily,
		all: Bool,
		revision: UInt64
	) async throws(NodeError) -> [IPAddress]? {
		guard let policy = currentDNSPolicy() else { throw .nameNotFound }
		let context = DNSLookupContext(revision: revision, policy: policy, route: .split)
		let families: LookupFamilies =
			switch family {
			case .ipv4: .ipv4
			case .ipv6: .ipv6
			case .any: .both
			}
		let addresses = try await lookUpName(hostname, families: families, context: context)
		guard revision == dnsRevision else { return nil }
		return try Self.candidates(addresses, family: family, all: all, prefersIPv6: false)
	}

	/// The compiled policy for the current map and exit-node selection; nil
	/// without a map.
	func currentDNSPolicy() -> DNSPolicy? {
		if let dnsPolicy { return dnsPolicy }
		dnsPolicy = snapshot.map(makeDNSPolicy)
		return dnsPolicy
	}

	func makeDNSPolicy(for snapshot: NetmapSnapshot) -> DNSPolicy {
		DNSPolicy(
			plan: DNSPlan(snapshot: snapshot, exitNodeID: configuration.preferences.selectedExitNodeID),
			searchDomains: NameLookup.searchDomains(in: snapshot)
		)
	}

	/// Go's `lookupIP` under the policy of `context`, which must be current:
	/// search candidates in order, A and AAAA in parallel. Without an exit node,
	/// a candidate no route covers whose every query failed goes to the host
	/// resolver; with one, positive forwarded answers are cached. After a policy
	/// change it asks nothing more, and its result means nothing.
	func lookUpName(
		_ hostname: String,
		families: LookupFamilies,
		context: DNSLookupContext
	) async throws(NodeError) -> [BART::IPAddress] {
		let revision = context.revision
		let exchange = dnsExchange ?? NodeDNSExchange(node: self, revision: revision, timers: timers)
		var hostLookup: (@Sendable (String, LookupFamilies) async -> HostLookupOutcome<NodeError>)?
		if context.usesHostFallback {
			hostLookup = { await self.lookUpOnHost($0, families: $1, revision: revision) }
		}
		do throws(NameLookupError<NodeError>) {
			return try await NameLookup.lookUp(
				hostname,
				families: families,
				searchDomains: context.policy.searchDomains,
				query: { name, type in
					await self.query(name, type: type, exchange: exchange, context: context)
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

	/// The host resolver's address for `name`, unless the policy that allowed
	/// asking it has changed: an exit node selected since must not leak the name.
	private func lookUpOnHost(
		_ name: String,
		families: LookupFamilies,
		revision: UInt64
	) async -> HostLookupOutcome<NodeError> {
		guard revision == dnsRevision else { return .failure(.nameResolutionFailed) }
		// NIO's getaddrinfo path gives one address of either family (MD3).
		let address = await (hostAddressLookup ?? Self.hostAddress)(name)
		// A cancelled lookup has no address either; that is not a missing name.
		guard !Task.isCancelled else { return .failure(.cancelled) }
		guard let address else { return .notFound }
		switch families {
		case .both: break
		case .ipv4: guard address.isIPv4 else { return .notFound }
		case .ipv6: guard !address.isIPv4 else { return .notFound }
		}
		return .addresses([address.raw])
	}

	/// One query as Go's embedded resolver answers it under tsnet: a name in
	/// an authoritative route from MagicDNS (node names and control's extra
	/// records), a forwarded name from its route's resolvers, and an unrouted
	/// name with SERVFAIL. Also reports `HasConfiguredRouteFor`.
	private func query(
		_ name: String,
		type: DNSRecordType,
		exchange: any DNSExchange,
		context: DNSLookupContext
	) async -> (DNSQueryOutcome<NodeError>, routed: Bool) {
		let (revision, plan, caches) = (context.revision, context.policy.plan, context.cachesAnswers)
		// Later search candidates of an overtaken lookup go nowhere.
		guard revision == dnsRevision else { return (.failure(.nameResolutionFailed), true) }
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
			if caches, let cached = publicAnswers.address(for: query.name, type: type, now: timers.now()) {
				return (.addresses([cached.raw]), routed)
			}
			let (outcome, ttl) = await ask(query, resolvers: resolvers, exchange: exchange, revision: revision)
			if caches, revision == dnsRevision, case .addresses(let found) = outcome, let first = found.first {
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
	/// ``dnsQueryTimeout`` fails with `timedOut`. A resolver whose turn comes
	/// after the policy of `revision` was replaced is not asked. Returns the answer's lowest
	/// TTL along with it.
	private func ask(
		_ query: DNSQuery,
		resolvers: [DNSResolver],
		exchange: any DNSExchange,
		revision: UInt64
	) async -> (DNSQueryOutcome<NodeError>, ttl: UInt32) {
		let schedule = ResolverSchedule.withDelays(resolvers)
		let timers = timers
		let outcome: ForwarderOutcome<NodeError>
		do throws(NodeError) {
			outcome = try await timers.withTimeout(Self.dnsQueryTimeout) { () async throws(NodeError) in
				let outcome = await ForwarderRace.run(schedule, now: timers.now, sleep: timers.sleep) {
					resolver async throws(NodeError) in
					guard await revision == self.dnsRevision else { throw .nameResolutionFailed }
					return try await exchange.exchange(query, with: resolver)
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

	/// The same for a query under the DNS policy of `revision`; throws once that
	/// policy was replaced.
	func reachesOverTailnet(_ address: IPAddress, revision: UInt64) throws(NodeError) -> Bool {
		guard revision == dnsRevision else { throw .nameResolutionFailed }
		return reachesOverTailnet(address)
	}

	/// This node's tailnet address of `remote`'s family, for a resolver socket.
	func localAddress(for remote: IPAddress) async throws(NodeError) -> IPAddress {
		let local = try await selfNode()
		guard let address = remote.isIPv4 ? local.ipv4Address : local.ipv6Address else { throw .unaddressable }
		return address
	}
}

/// Control's DNS policy as lookups use it.
struct DNSPolicy: Sendable, Equatable {
	let plan: DNSPlan
	let searchDomains: [String]
}

/// The policy, its revision and the way of resolving that one lookup attempt
/// uses, read together. Host fallback and caching follow from the route, so
/// they cannot contradict it.
struct DNSLookupContext: Sendable {
	enum Route {
		case split
		case exitNode
	}

	let revision: UInt64
	let policy: DNSPolicy
	let route: Route

	/// Names never go to the host's resolver while an exit node is selected (EX3).
	var usesHostFallback: Bool { route == .split }
	var cachesAnswers: Bool { route == .exitNode }
}
