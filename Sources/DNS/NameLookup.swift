// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from tailscale.com v1.106.3 tsnet/dns_lookup.go (lookupIP,
// searchCandidates, searchDomainsFromNetmap, hostFallbackName,
// lookupCandidate, parseResponse, candidateResult.asError).
package import BART
package import Control

/// The address families a lookup asks for: Go's "ip4", "ip6" and "ip".
package enum LookupFamilies: Sendable, Equatable {
	case ipv4
	case ipv6
	case both

	var types: [DNSRecordType] {
		switch self {
		case .ipv4: [.a]
		case .ipv6: [.aaaa]
		case .both: [.a, .aaaa]
		}
	}
}

/// One query's result, as Go's `parseResponse` classifies a reply.
package enum DNSQueryOutcome<Failure: Error & Sendable>: Sendable {
	/// Records of the queried type.
	case addresses([IPAddress])
	/// NXDOMAIN, or a successful reply without records of the queried type.
	case notFound
	/// SERVFAIL, REFUSED or any other failure code.
	case serverFailure
	/// The query failed: a transport error, or a reply Go refuses.
	case failure(Failure)
}

/// What the host's resolver returned for a candidate.
package enum HostLookupOutcome<Failure: Error & Sendable>: Sendable {
	case addresses([IPAddress])
	case notFound
	case failure(Failure)
}

/// Why a lookup returned no address, as Go's `candidateResult.asError`
/// reports it.
package enum NameLookupError<Failure: Error & Sendable>: Error {
	/// No such host, or no records of the requested families.
	case notFound
	/// The resolvers answered SERVFAIL or REFUSED ("server misbehaving").
	case serverFailure
	/// A query or the host lookup failed; the first such error.
	case failed(Failure)
	/// The caller's task was cancelled before an answer.
	case cancelled
}

/// Go's tsnet name lookup (`dnsResolver.lookupIP`): search candidates in
/// ndots=1 order, A and AAAA queries in parallel, and the host resolver only
/// for a candidate no route covers whose every query failed.
package enum NameLookup {
	/// A candidate's result: Go's `candidateResult`.
	private enum Candidate<Failure: Error & Sendable> {
		case addresses([IPAddress])
		case notFound
		/// A server failure, with the first query error when one failed.
		case serverFailure(Failure?)
		case failure(Failure)

		var error: NameLookupError<Failure> {
			switch self {
			case .addresses, .notFound: .notFound
			case .serverFailure(let error?), .failure(let error): .failed(error)
			case .serverFailure(nil): .serverFailure
			}
		}
	}

	/// Resolves `host`, which must not be an IP literal. `query` asks the
	/// tailnet's resolver for one name and type and reports whether a route
	/// covers the name; `hostLookup` asks the host's resolver, or is nil
	/// where there is none. Returns the first candidate's addresses, IPv4
	/// first, or throws the last candidate's error.
	package static func lookUp<Failure: Error & Sendable>(
		_ host: String,
		families: LookupFamilies,
		searchDomains: [String],
		query: @escaping @Sendable (String, DNSRecordType) async -> (DNSQueryOutcome<Failure>, routed: Bool),
		hostLookup: (@Sendable (String, LookupFamilies) async -> HostLookupOutcome<Failure>)?
	) async throws(NameLookupError<Failure>) -> [IPAddress] {
		let host = host.trimmingWhitespace
		guard let names = searchCandidates(host, searchDomains: searchDomains) else { throw .notFound }
		var last: Candidate<Failure> = .notFound
		for name in names {
			guard !Task.isCancelled else { throw .cancelled }
			let result = await candidate(
				name,
				families: families,
				fallbackName: hostFallbackName(candidate: name, host: host),
				query: query,
				hostLookup: hostLookup
			)
			if case .addresses(let addresses) = result, !addresses.isEmpty { return addresses }
			// A cancelled query or host lookup looks like a missing name.
			guard !Task.isCancelled else { throw .cancelled }
			last = result
		}
		throw last.error
	}

	/// Go's `lookupCandidate`: the host resolver only when no route covers
	/// the name and every query failed or answered SERVFAIL.
	private static func candidate<Failure: Error & Sendable>(
		_ name: String,
		families: LookupFamilies,
		fallbackName: String,
		query: @escaping @Sendable (String, DNSRecordType) async -> (DNSQueryOutcome<Failure>, routed: Bool),
		hostLookup: (@Sendable (String, LookupFamilies) async -> HostLookupOutcome<Failure>)?
	) async -> Candidate<Failure> {
		let results = await withTaskGroup(of: (Int, DNSQueryOutcome<Failure>, Bool).self) { group in
			for (index, type) in families.types.enumerated() {
				group.addTask {
					let (outcome, routed) = await query(name, type)
					return (index, outcome, routed)
				}
			}
			var results: [(DNSQueryOutcome<Failure>, routed: Bool)?] = Array(
				repeating: nil,
				count: families.types.count
			)
			for await (index, outcome, routed) in group { results[index] = (outcome, routed) }
			return results.compactMap(\.self)
		}
		var addresses: [IPAddress] = []
		var allNotFound = true
		var allFailed = true
		var firstError: Failure?
		for (outcome, _) in results {
			switch outcome {
			case .addresses(let found):
				addresses += found
				allNotFound = false
				allFailed = false
			case .notFound:
				allFailed = false
			case .serverFailure:
				allNotFound = false
			case .failure(let error):
				allNotFound = false
				firstError = firstError ?? error
			}
		}
		if !addresses.isEmpty { return .addresses(addresses) }
		// A route for either family rules out the host resolver.
		let routed = results.contains { $0.routed }
		if !routed, allFailed, let hostLookup {
			switch await hostLookup(fallbackName, families) {
			case .addresses(let found): return found.isEmpty ? .notFound : .addresses(found)
			case .notFound: return .notFound
			case .failure(let error): return .failure(error)
			}
		}
		if allNotFound { return .notFound }
		// A query failure takes precedence over another family's denial.
		return .serverFailure(firstError)
	}

	/// Go's `parseResponse` for a reply that answers `query`: a truncated
	/// reply is refused; NXDOMAIN and a reply without records of the queried
	/// type are not found; any other failure code is a server failure. IPv4
	/// addresses mapped into AAAA records are ignored.
	package static func classify(_ reply: DNSResponse, for query: DNSQuery) -> DNSQueryOutcome<DNSMessageError> {
		if reply.truncated { return .failure(.malformed) }
		switch reply.code {
		case .noError: break
		case .nameError: return .notFound
		case .failure: return .serverFailure
		}
		let addresses = reply.addresses(for: query).addresses.filter { !$0.isIPv4Mapped }
		return addresses.isEmpty ? .notFound : .addresses(addresses)
	}

	/// Go's `searchCandidates`: names to query for `host` in ndots=1 order,
	/// with their case kept and no trailing dot. A trailing dot makes `host`
	/// absolute; a dotted name is tried before the search domains, a single
	/// label after them. Nil for an empty or invalid name.
	package static func searchCandidates(_ host: String, searchDomains: [String]) -> [String]? {
		let absolute = host.hasSuffix(".")
		let host = absolute ? String(host.dropLast()) : host
		guard !host.isEmpty, let name = DNSName.validated(host), !name.isEmpty else { return nil }
		if absolute { return [name] }
		let qualified = searchDomains.filter { !$0.isEmpty }.compactMap { DNSName.validated(host + "." + $0) }
		return host.contains(".") ? [name] + qualified : qualified + [name]
	}

	/// Go's `searchDomainsFromNetmap`: control's search domains in order, then
	/// the MagicDNS suffix when MagicDNS is on, lowercased, each once, without
	/// the root or an invalid name.
	package static func searchDomains(in snapshot: NetmapSnapshot?) -> [String] {
		guard let snapshot else { return [] }
		let dns = snapshot.dnsConfig ?? DNSConfig()
		var result: [String] = []
		func add(_ domain: String) {
			guard let domain = DNSPlan.fqdn(domain), !domain.isEmpty, !result.contains(domain) else { return }
			result.append(domain)
		}
		dns.searchDomains.forEach(add)
		if dns.magicDNS, let name = DNSPlan.fqdn(snapshot.node?.name ?? ""), let dot = name.firstIndex(of: ".") {
			add(String(name[name.index(after: dot)...]))
		}
		return result
	}

	/// Go's `hostFallbackName`: the name given to the host resolver for
	/// `candidate`. Absolute, except that a single-label `host` without a
	/// trailing dot keeps its form, so the host can apply its own search list.
	package static func hostFallbackName(candidate: String, host: String) -> String {
		let bare = !host.hasSuffix(".") && !host.contains(".")
		if bare, DNSName.validated(host) == candidate { return host }
		return candidate + "."
	}
}

extension IPAddress {
	/// An IPv4 address mapped into IPv6 (`::ffff:a.b.c.d`).
	var isIPv4Mapped: Bool {
		guard case .v6(let bytes) = self else { return false }
		return (0..<10).allSatisfy { bytes[$0] == 0 } && bytes[10] == 0xFF && bytes[11] == 0xFF
	}
}

extension String {
	/// Without leading and trailing ASCII whitespace, as Go's `strings.TrimSpace`
	/// trims a host.
	fileprivate var trimmingWhitespace: String {
		let isSpace = { (c: Character) in
			c == " " || c == "\t" || c == "\n" || c == "\r" || c == "\u{0B}" || c == "\u{0C}"
		}
		return String(drop(while: isSpace).reversed().drop(while: isSpace).reversed())
	}
}
