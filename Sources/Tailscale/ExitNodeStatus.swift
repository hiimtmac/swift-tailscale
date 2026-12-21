// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// The peers that can carry this node's internet traffic, and what the node's
/// ``NodePreferences/exitNodeID`` selection achieved. Read it as
/// ``TailscaleNode/exitNodeStatus`` and follow it with
/// ``TailscaleNode/exitNodeStatusUpdates()``.
public struct ExitNodeStatus: Sendable, Equatable {
	/// Peers offering an exit node, sorted by ``NodeInfo/id``: control approved
	/// both default routes (`0.0.0.0/0` and `::/0`), as Go's `ExitNodeOption`
	/// reports. Presence is in each peer's ``NodeInfo/status``; an offline or
	/// expired candidate stays listed but cannot become active.
	public let candidates: [NodeInfo]
	public let selection: ExitNodeSelection

	init(candidates: [NodeInfo] = [], selection: ExitNodeSelection = .off) {
		self.candidates = candidates
		self.selection = selection
	}
}

/// What a node's exit-node selection achieved. Internet traffic fails closed
/// in every state other than ``off`` and ``active(_:)``: it is dropped, never
/// sent over the local network.
public enum ExitNodeSelection: Sendable, Equatable {
	/// No exit node is selected. Internet destinations have no tailnet route
	/// and public names are not resolved.
	case off
	/// Requested and not yet in effect: the node waits for its first network
	/// map, or for a relay or direct path to the exit node. Internet packets
	/// are dropped meanwhile, so connections retry or time out.
	case pending(stableID: String)
	/// Requested but unusable. Internet connections and public name lookups
	/// throw ``NodeError/exitNodeUnavailable(_:)`` with `reason`.
	case unavailable(stableID: String, reason: ExitNodeUnavailableReason)
	/// The exit node's default routes are installed. This does not show that
	/// it forwards to the internet; probe a public destination for that.
	case active(ExitNodeRoute)

	/// The requested exit node's stable ID, or nil when ``off``.
	public var stableID: String? {
		switch self {
		case .off: nil
		case .pending(let id), .unavailable(let id, _): id
		case .active(let route): route.peer.stableID
		}
	}
}

/// Why a selected exit node cannot carry traffic.
public enum ExitNodeUnavailableReason: Sendable, Equatable {
	/// The network map has no peer with the selected stable ID.
	case notInNetworkMap
	/// The peer offers no default route, or none in the requested address family.
	case notOffered
	/// The peer's node key expired.
	case expired
	/// Control reports the peer offline. Go keeps routing to an offline exit
	/// node; this node fails closed instead.
	case offline
}

/// An exit node in effect.
public struct ExitNodeRoute: Sendable, Equatable {
	public let peer: NodeInfo
	/// Whether IPv4 internet traffic uses the exit node: it offers
	/// `0.0.0.0/0` and this node has a tailnet IPv4 address.
	public let ipv4: Bool
	/// Whether IPv6 internet traffic uses the exit node: it offers `::/0` and
	/// this node has a tailnet IPv6 address.
	public let ipv6: Bool
	/// Where public names are resolved.
	public let nameResolution: ExitNodeNameResolution
}

/// Where a node resolves public names while an exit node is in use, chosen as
/// Go's `dnsConfigForNetmap` chooses. Tailnet names are always answered
/// locally first, and the host's resolver is never used. Every resolver is
/// reached through the tailnet: a public resolver through the exit node.
public enum ExitNodeNameResolution: Sendable, Equatable {
	/// The exit node's own resolver, over DNS-over-HTTPS on its peer API, or
	/// for a WireGuard-only exit node the resolvers it advertises.
	case exitNode
	/// Control's resolvers: those marked for use with an exit node or, for an
	/// exit node too old to resolve names itself, control's default resolvers.
	case controlResolvers
	/// Control's fallback resolvers, for an exit node too old to resolve names
	/// when control configures no default resolvers.
	case fallbackResolvers
	/// No resolver is available: public names throw
	/// ``NodeError/nameResolutionFailed``.
	case unavailable
}
