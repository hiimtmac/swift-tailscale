// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control

/// Settings a running node can change, like Go's `ipn.Prefs` edited with
/// `tailscale set`. A node starts with ``NodeConfiguration/preferences`` and
/// changes them with ``TailscaleNode/updatePreferences(_:)``. Fixed options,
/// such as the control URL and ephemeral registration, stay in
/// ``NodeConfiguration``. These are the requested settings; status queries
/// report what took effect.
public struct NodePreferences: Sendable, Equatable {
	/// The name this node registers. Control derives its MagicDNS name from it
	/// and may add a suffix when another device already uses the name. nil
	/// leaves the name to the control server; an empty string is kept distinct.
	public var hostname: String?
	/// Whether connections to addresses in peers' advertised subnet routes go to
	/// those peers, like `tailscale set --accept-routes` (Go's `RouteAll`). A
	/// peer's own tailnet addresses are always reachable. Selecting an exit node
	/// does not accept its subnet routes.
	public var acceptsSubnetRoutes: Bool
	/// The stable ID (``NodeInfo/stableID``) of the peer that carries this
	/// node's internet traffic and public name lookups, like
	/// `tailscale set --exit-node`. nil, or an empty string as in Go, selects
	/// none. The ID is not checked against the network map: a missing peer
	/// fails closed until it appears. ``TailscaleNode/exitNodeStatus`` reports
	/// what took effect and lists candidates.
	public var exitNodeID: String?

	public init(
		hostname: String? = nil,
		acceptsSubnetRoutes: Bool = NodeConfiguration.defaultAcceptsSubnetRoutes,
		exitNodeID: String? = nil
	) {
		self.hostname = hostname
		self.acceptsSubnetRoutes = acceptsSubnetRoutes
		self.exitNodeID = exitNodeID
	}

	/// ``exitNodeID`` with Go's empty-string spelling of "none" removed.
	var selectedExitNodeID: String? { exitNodeID.flatMap { $0.isEmpty ? nil : $0 } }

	var routePolicy: PeerRoutePolicy {
		PeerRoutePolicy(acceptsSubnetRoutes: acceptsSubnetRoutes, exitNodeID: selectedExitNodeID)
	}
}
