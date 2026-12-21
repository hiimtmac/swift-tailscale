// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
import Control
import DNS

extension TailscaleNode {
	/// How long a public lookup waits for a pending selection to apply.
	static let exitNodeLookupWait = Duration.seconds(10)
	/// Positive answers kept per exit-node selection, at most this many names.
	static let publicAnswerCacheLimit = 512

	/// Resolves a name MagicDNS does not answer through the selected exit
	/// node's resolver path, with search domains, as Go's tsnet `LookupIP`
	/// does: the first address of the preferred family, or with `all` the
	/// first of each family the exit node routes, IPv6 first. The host's
	/// resolver is never used (EX3).
	func resolvePublic(
		_ hostname: String,
		family: IPAddressFamily,
		all: Bool = false
	) async throws(NodeError) -> [IPAddress] {
		// A switch while the query is outstanding restarts it under the new
		// selection, so a previous selection's answer or failure is never
		// returned.
		for _ in 0..<3 {
			let route = try await settledExitNode()
			guard let snapshot, snapshot.peers[route.peer.id] != nil else {
				throw .exitNodeUnavailable(.notInNetworkMap)
			}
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
			let selected = route.peer.stableID
			if publicAnswers.selection != selected { publicAnswers = PublicAnswerCache(selection: selected) }
			let result: Result<[BART::IPAddress], NodeError>
			do throws(NodeError) {
				result = try await .success(
					lookUpName(
						hostname,
						families: families,
						plan: DNSPlan(snapshot: snapshot, exitNodeID: selected),
						searchDomains: NameLookup.searchDomains(in: snapshot),
						cacheKey: selected,
						hostFallback: false
					)
				)
			} catch {
				result = .failure(error)
			}
			guard case .active(let current) = publishedExitNodeStatus.selection, current.peer.stableID == selected
			else { continue }
			return try Self.candidates(result.get(), family: family, all: all, prefersIPv6: !route.ipv4 && route.ipv6)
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
