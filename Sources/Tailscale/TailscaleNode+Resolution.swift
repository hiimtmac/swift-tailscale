// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

extension TailscaleNode {
	/// Resolves `hostname` as Go's tsnet dialer does, without system DNS
	/// configuration. Numeric addresses and current tailnet node names are
	/// answered locally: full names and names relative to this node's tailnet
	/// suffix are case-insensitive, with one optional trailing dot, and short
	/// names work independently of the tailnet's MagicDNS setting. Tailnet
	/// names never leave the node.
	///
	/// Other names follow the tailnet's DNS policy: control's search domains,
	/// then its split-DNS routes and default resolvers, reached over the
	/// tailnet when a tailnet node or accepted subnet route covers a
	/// resolver's address and over the host's network otherwise. A name no
	/// route covers, whose queries all failed, goes to the host's own
	/// resolver, which returns one address of either family. While
	/// ``NodePreferences/exitNodeID`` selects an exit node, names go to the
	/// resolvers Go chooses for it, through the tailnet, and never to the
	/// host's resolver. See <doc:ResolvingNames>.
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
	/// `.any` a name's first address of each family (with an exit node, each
	/// family it routes), IPv6 first, which the hostname dial races. A tailnet
	/// name gives one address, as Go's dialer resolves it. `resolve` takes the
	/// first.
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
			return try await resolveName(hostname, family: family, all: bothFamilies && family == .any)
		}
		guard family.accepts(address) else { throw .nameNotFound }
		return [address]
	}

	/// A tailnet name's address in `family`, empty in a family it lacks; nil for
	/// a name that is not the tailnet's.
	func tailnetAddresses(
		_ hostname: String,
		family: IPAddressFamily
	) -> [IPAddress]? {
		guard let both = magicDNS.addresses(hostname) else { return nil }
		let address: IPAddress? =
			switch family {
			case .ipv4: both.ipv4
			case .ipv6: both.ipv6
			case .any: both.ipv4 ?? both.ipv6
			}
		return address.map { [$0] } ?? []
	}
}
