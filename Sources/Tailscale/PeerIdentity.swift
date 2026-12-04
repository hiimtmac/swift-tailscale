// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Who is at the other end of a tailnet connection: the device, its owner, and
/// the application capabilities the tailnet policy grants it. This is the
/// answer to Go's `WhoIs`.
public struct PeerIdentity: Sendable, Equatable {
	public let node: NodeInfo
	public let user: UserInfo
	/// Application capabilities this peer holds toward this node, from the
	/// tailnet policy's grants (Go's `CapMap`): each capability name maps to its
	/// values as raw JSON text, in policy order. A peer that is not covered by
	/// tailnet lock holds at most `tailscale.com/cap/ingress`.
	public let capabilities: [String: [String]]
}
