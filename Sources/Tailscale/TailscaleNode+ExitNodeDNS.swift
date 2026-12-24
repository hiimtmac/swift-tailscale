// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
import Control
import DNS

extension TailscaleNode {
	/// How long a public lookup waits for a pending selection to apply.
	static let exitNodeLookupWait = Duration.seconds(10)
	/// Positive answers kept per DNS policy, at most this many names.
	static let publicAnswerCacheLimit = 512

	/// Resolves a name MagicDNS does not answer through the selected exit
	/// node's resolver path, with search domains, as Go's tsnet `LookupIP`
	/// does: the first address of the preferred family, or with `all` the
	/// first of each family the exit node routes, IPv6 first. The host's
	/// resolver is never used (EX3). Nil when the selection changed or became
	/// unusable while the query was outstanding.
	func resolvePublic(
		_ hostname: String,
		family: IPAddressFamily,
		all: Bool,
		revision: UInt64
	) async throws(NodeError) -> [IPAddress]? {
		let route = try await settledExitNode()
		guard revision == dnsRevision else { return nil }
		guard let snapshot, snapshot.peers[route.peer.id] != nil, let policy = currentDNSPolicy() else {
			throw .exitNodeUnavailable(.notInNetworkMap)
		}
		let context = DNSLookupContext(revision: revision, policy: policy, route: .exitNode)
		let families: LookupFamilies
		switch family {
		case .ipv4: families = .ipv4
		case .ipv6: families = .ipv6
		// With `all`, only the families the exit node routes; one it
		// does not would fail to connect.
		case .any where all:
			switch (route.ipv4, route.ipv6) {
			case (true, true): families = .both
			case (true, false): families = .ipv4
			case (false, true): families = .ipv6
			case (false, false): throw .nameNotFound
			}
		case .any: families = .both
		}
		let result: Result<[BART::IPAddress], NodeError>
		do throws(NodeError) {
			result = try await .success(
				lookUpName(hostname, families: families, context: context)
			)
		} catch {
			result = .failure(error)
		}
		guard revision == dnsRevision, case .active(let current) = publishedExitNodeStatus.selection,
			current.peer.stableID == route.peer.stableID
		else { return nil }
		return try Self.candidates(result.get(), family: family, all: all, prefersIPv6: !route.ipv4 && route.ipv6)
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
}

/// Positive public answers under one DNS policy, until their TTL.
struct PublicAnswerCache {
	private struct Key: Hashable {
		let name: String
		let type: DNSRecordType
	}

	/// Expiry as `NodeTimers` elapsed time.
	private var entries: [Key: (address: IPAddress, expiry: Duration)] = [:]

	var isEmpty: Bool { entries.isEmpty }

	func address(for name: String, type: DNSRecordType, now: Duration) -> IPAddress? {
		guard let entry = entries[Key(name: name, type: type)], entry.expiry > now else { return nil }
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
		let key = Key(name: name, type: type)
		if entries[key] == nil, entries.count >= TailscaleNode.publicAnswerCacheLimit { makeRoom(now: now) }
		// TTLs are capped at a day.
		entries[key] = (address, now + .seconds(Int(min(ttl, 86_400))))
	}

	/// Drops expired answers, or the one that expires first when none has.
	private mutating func makeRoom(now: Duration) {
		entries = entries.filter { $0.value.expiry > now }
		guard entries.count >= TailscaleNode.publicAnswerCacheLimit,
			let next = entries.min(by: { $0.value.expiry < $1.value.expiry })
		else { return }
		entries.removeValue(forKey: next.key)
	}
}
