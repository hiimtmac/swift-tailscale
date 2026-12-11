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
}
