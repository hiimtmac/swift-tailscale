// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

extension TailscaleNode {
	/// Resolves numeric addresses and current tailnet node names without host
	/// DNS or system configuration. Full names and names relative to this
	/// node's tailnet suffix are case-insensitive, with one optional trailing
	/// dot. Like Go's embedded dialer, short names work independently of the
	/// tailnet's system MagicDNS setting.
	///
	/// While ``NodePreferences/exitNodeID`` selects an exit node, other names
	/// go to the resolvers Go chooses for it, reached through the tailnet,
	/// never the host's resolver; see <doc:ResolvingNames>. Tailnet names are
	/// never sent there.
	///
	/// Waits for the first netmap; cancellation affects only this caller.
	/// Unknown names and unavailable address families throw `nameNotFound`; a
	/// failed resolver throws ``NodeError/nameResolutionFailed`` and an
	/// unusable exit node ``NodeError/exitNodeUnavailable(_:)``.
	/// Preserve the returned hostname for TLS verification and HTTP authority;
	/// resolving a name neither authenticates TLS nor enables a subnet route.
	public func resolve(
		_ hostname: String,
		family: IPAddressFamily = .any
	) async throws(NodeError) -> ResolvedHost {
		guard let address = try await resolveCandidates(hostname, family: family).first else { throw .nameNotFound }
		return ResolvedHost(hostname: hostname, address: address)
	}

	/// The addresses `hostname` resolves to: one, or with `bothFamilies` and
	/// `.any` a public name's first address of each family the exit node
	/// routes, IPv6 first, which the hostname dial races. A tailnet name gives
	/// one address, as Go's dialer resolves it. `resolve` takes the first.
	func resolveCandidates(
		_ hostname: String,
		family: IPAddressFamily,
		bothFamilies: Bool = false
	) async throws(NodeError) -> [IPAddress] {
		try await waitForMap()
		let address: IPAddress
		do throws(NodeError) {
			address = try IPAddress(hostname)
		} catch {
			// Failure to parse a numeric address is expected for a hostname.
			if let both = magicDNS.addresses(hostname) {
				let candidates: [IPAddress?] =
					switch family {
					case .ipv4: [both.ipv4]
					case .ipv6: [both.ipv6]
					case .any: [both.ipv4 ?? both.ipv6]
					}
				// Tailnet names never leave the node, even in a family they lack.
				return candidates.compactMap(\.self)
			}
			// Other names go through a selected exit node only.
			guard configuration.preferences.selectedExitNodeID != nil else { throw .nameNotFound }
			let all = bothFamilies && family == .any
			let addresses = try await resolvePublic(hostname, family: family, all: all)
			// Go's netx.RaceDial interleaves IPv6 first.
			return all ? addresses.filter { !$0.isIPv4 } + addresses.filter(\.isIPv4) : addresses
		}
		guard family.accepts(address) else { throw .nameNotFound }
		return [address]
	}
}
