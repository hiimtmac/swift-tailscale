// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// A control-service authorization outcome. Authorization does not imply that
/// an address has arrived or that a particular peer is reachable.
public enum Authorization: Sendable, Equatable {
	case authorized
	/// Registered, but a tailnet administrator must approve the device before it
	/// can reach peers. The state becomes ``authorized`` once approved.
	case machineApprovalRequired
	case interactiveRequired(url: String)
	/// The node key expired. The node stays registered and keeps its control
	/// connection, network map and name lookups, but reaches no peers until
	/// control extends the key (an administrator, or reauthentication) or the
	/// node restarts, which registers a new key. A later network map with an
	/// extended key moves the state back to ``authorized``.
	case keyExpired
}
