// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
import DNS
import NIOSSL

extension TailscaleNode {
	/// How long a public lookup waits for a pending selection to apply.
	static let exitNodeLookupWait = Duration.seconds(10)
	/// Positive answers kept per exit-node selection, at most this many names.
	static let publicAnswerCacheLimit = 512

	/// Resolves a name MagicDNS does not answer through the selected exit
	/// node's resolver path: the first address of the preferred family, or with
	/// `all` the first of each family, preferred first. The host's resolver is
	/// never used (EX3).
	func resolvePublic(
		_ hostname: String,
		family: IPAddressFamily,
		all: Bool = false
	) async throws(NodeError) -> [IPAddress] {
		// A switch while the query is outstanding restarts it under the new
		// selection, so a previous selection's answer is never returned.
		for _ in 0..<3 {
			let route = try await settledExitNode()
			guard let snapshot, let exitNode = snapshot.peers[route.peer.id] else {
				throw .exitNodeUnavailable(.notInNetworkMap)
			}
			let plan = ExitNodeDNSPlan(snapshot: snapshot, exitNode: exitNode)
			let (resolvers, routed) = plan.resolvers(for: hostname)
			guard !resolvers.isEmpty else { throw routed ? .nameNotFound : .nameResolutionFailed }
			let types: [DNSRecordType] =
				switch family {
				case .ipv4: [.a]
				case .ipv6: [.aaaa]
				// With `all`, only the families the exit node routes; one it
				// does not would fail to connect.
				case .any where all: (route.ipv4 ? [.a] : []) + (route.ipv6 ? [.aaaa] : [])
				case .any: route.ipv4 || !route.ipv6 ? [.a, .aaaa] : [.aaaa, .a]
				}
			let selected = route.peer.stableID
			let answers = try await lookUp(hostname, types: types, resolvers: resolvers, cacheKey: selected, all: all)
			guard case .active(let current) = publishedExitNodeStatus.selection, current.peer.stableID == selected
			else { continue }
			guard !answers.isEmpty else { throw .nameNotFound }
			return answers
		}
		throw .exitNodeUnavailable(.notInNetworkMap)
	}

	/// Waits, within the caller's cancellation and ``exitNodeLookupWait``,
	/// for the selection to be active or definitely unavailable.
	private func settledExitNode() async throws(NodeError) -> ExitNodeRoute {
		if let settled = try settledSelection() { return settled }
		return try await timers.withTimeout(Self.exitNodeLookupWait) { () async throws(NodeError) in
			try await self.waitForSettledSelection()
		}
	}

	private func waitForSettledSelection() async throws(NodeError) -> ExitNodeRoute {
		while true {
			if let settled = try settledSelection() { return settled }
			// nil: the node stopped with the selection still pending.
			guard try await nextExitNodeStatus(after: exitNodeRevision) != nil else { throw .stopped }
		}
	}

	/// The active route, a thrown definite failure, or nil while pending.
	private func settledSelection() throws(NodeError) -> ExitNodeRoute? {
		guard !Task.isCancelled else { throw .cancelled }
		switch publishedExitNodeStatus.selection {
		case .active(let route): return route
		case .unavailable(_, let reason): throw .exitNodeUnavailable(reason)
		case .off: throw .nameNotFound
		case .pending: return nil
		}
	}

	/// The first address for `hostname` of the first of `types` that has one,
	/// or with `all` of each, in order, from the cache or the resolvers. Empty
	/// when the name does not exist or has none of those records.
	private func lookUp(
		_ hostname: String,
		types: [DNSRecordType],
		resolvers: [DNSResolver],
		cacheKey: String,
		all: Bool
	) async throws(NodeError) -> [IPAddress] {
		// The TLS context loads the system trust roots, so only a list with
		// an https resolver builds it.
		let exchange =
			dnsExchange
			?? NodeDNSExchange(
				node: self,
				tlsContext: NodeDNSExchange.needsTLS(resolvers) ? dohTLSContext() : nil,
				timers: timers
			)
		var answers: [IPAddress] = []
		if publicAnswers.selection != cacheKey { publicAnswers = PublicAnswerCache(selection: cacheKey) }
		for type in types {
			let query: DNSQuery
			do {
				query = try DNSQuery(id: UInt16.random(in: .min ... .max), name: hostname, type: type)
			} catch {
				throw .nameNotFound
			}
			if let cached = publicAnswers.address(for: query.name, type: type, now: timers.now()) {
				answers.append(cached)
				if all { continue } else { break }
			}
			switch try await ask(query, resolvers: resolvers, exchange: exchange) {
			case .noError(let addresses, let ttl):
				guard let first = addresses.first else { continue }
				if publicAnswers.selection == cacheKey {
					publicAnswers.insert(first, for: query.name, type: type, ttl: ttl, now: timers.now())
				}
				answers.append(first)
				if !all { return answers }
			case .nameError:
				// NXDOMAIN applies to every record type, but keeps an address
				// another type already returned.
				return answers
			}
		}
		return answers
	}

	private enum Answer {
		case noError([IPAddress], ttl: UInt32)
		case nameError
	}

	/// Races the resolvers as Go's forwarder does (`forwardWithDestChan`):
	/// each starts at its `ResolverSchedule` delay, well-known numeric ones
	/// after their DoH endpoint. The first NOERROR or NXDOMAIN answer wins;
	/// SERVFAIL, REFUSED and transport failures are soft, and the first of
	/// them is thrown only when no resolver answers.
	private func ask(
		_ query: DNSQuery,
		resolvers: [DNSResolver],
		exchange: any DNSExchange
	) async throws(NodeError) -> Answer {
		let schedule = ResolverSchedule.withDelays(resolvers)
		let sleep = timers.sleep
		let outcome = await withTaskGroup(of: Result<DNSResponse, NodeError>.self) { group in
			for entry in schedule {
				group.addTask {
					if entry.delay > .zero {
						do { try await sleep(entry.delay) } catch { return .failure(.cancelled) }
					}
					do throws(NodeError) {
						return try await .success(exchange.exchange(query, with: entry.resolver))
					} catch {
						return .failure(error)
					}
				}
			}
			var firstError: NodeError?
			for await result in group {
				switch result {
				case .success(let reply):
					if case .failure = reply.code {
						firstError = firstError ?? .nameResolutionFailed
						continue
					}
					group.cancelAll()
					return Result<DNSResponse, NodeError>.success(reply)
				case .failure(let error):
					if error != .cancelled { firstError = firstError ?? error }
				}
			}
			return .failure(firstError ?? (Task.isCancelled ? .cancelled : .nameResolutionFailed))
		}
		let reply: DNSResponse
		switch outcome {
		case .success(let value): reply = value
		case .failure(let error): throw error
		}
		if reply.code == .nameError { return .nameError }
		let (addresses, ttl) = reply.addresses(for: query)
		return .noError(addresses.map(IPAddress.init), ttl: ttl)
	}

	private func dohTLSContext() -> NIOSSLContext? {
		if let dohContext { return dohContext }
		// Without a TLS context (no usable system trust), https resolvers fail
		// their lookups with nameResolutionFailed; others still work.
		dohContext = try? NIOSSLContext(configuration: .makeClientConfiguration())
		return dohContext
	}

	func useDNSExchange(_ exchange: any DNSExchange) {
		dnsExchange = exchange
	}

	/// This node's tailnet address of `remote`'s family, for a resolver socket.
	func localAddress(for remote: IPAddress) async throws(NodeError) -> IPAddress {
		let local = try await selfNode()
		guard let address = remote.isIPv4 ? local.ipv4Address : local.ipv6Address else { throw .unaddressable }
		return address
	}
}

/// Positive public answers for one exit-node selection, until their TTL.
struct PublicAnswerCache {
	let selection: String?
	/// Expiry as `NodeTimers` elapsed time.
	private var entries: [String: (address: IPAddress, expiry: Duration)] = [:]

	init(selection: String? = nil) {
		self.selection = selection
	}

	func address(for name: String, type: DNSRecordType, now: Duration) -> IPAddress? {
		guard let entry = entries["\(type.rawValue) \(name)"], entry.expiry > now else { return nil }
		return entry.address
	}

	mutating func insert(
		_ address: IPAddress,
		for name: String,
		type: DNSRecordType,
		ttl: UInt32,
		now: Duration
	) {
		guard ttl > 0 else { return }
		if entries.count >= TailscaleNode.publicAnswerCacheLimit { entries.removeAll(keepingCapacity: true) }
		// TTLs are capped at a day.
		entries["\(type.rawValue) \(name)"] = (address, now + .seconds(Int(min(ttl, 86_400))))
	}
}
