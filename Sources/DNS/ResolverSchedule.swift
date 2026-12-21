// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Control

/// A resolver and how long after the query starts to send to it.
package struct ScheduledResolver: Sendable {
	package let resolver: DNSResolver
	package let delay: Duration

	package init(resolver: DNSResolver, delay: Duration) {
		self.resolver = resolver
		self.delay = delay
	}
}

/// The order and start delays Go's forwarder uses to race a route's resolvers.
package enum ResolverSchedule {
	/// How long a well-known server's DoH query leads its plain port-53 one.
	package static let dohHeadStart = Duration.milliseconds(500)
	/// The added delay for each further address of a well-known host, per family.
	package static let wellKnownHostBackupDelay = Duration.milliseconds(200)

	/// Go's `resolversWithDelays`: each well-known numeric resolver's DoH
	/// endpoint first and at once (one per provider), then the resolvers in
	/// order. A well-known one waits for its DoH head start, plus the backup
	/// delay if an earlier address of the same provider and family came first,
	/// and a DoH-only one is dropped. Others start at once.
	package static func withDelays(_ resolvers: [DNSResolver]) -> [ScheduledResolver] {
		var result: [ScheduledResolver] = []
		var dohOnly: [String: Bool] = [:]
		for resolver in resolvers {
			guard case .plaintext(let address) = resolver.addr,
				let (base, only) = PublicDoHProviders.endpoint(of: address.ip.address), dohOnly[base] == nil
			else { continue }
			dohOnly[base] = only
			result.append(ScheduledResolver(resolver: DNSResolver(addr: .https(base)), delay: .zero))
		}
		var earlier: [String: Int] = [:]
		for resolver in resolvers {
			guard case .plaintext(let address) = resolver.addr,
				let (base, _) = PublicDoHProviders.endpoint(of: address.ip.address)
			else {
				result.append(ScheduledResolver(resolver: resolver, delay: .zero))
				continue
			}
			if dohOnly[base] == true { continue }
			let key = base + (address.ip.isIPv4 ? "/32" : "/128")
			let count = earlier[key, default: 0]
			earlier[key] = count + 1
			result.append(
				ScheduledResolver(
					resolver: resolver,
					delay: dohHeadStart + (count > 0 ? wellKnownHostBackupDelay : .zero)
				)
			)
		}
		return result
	}
}
