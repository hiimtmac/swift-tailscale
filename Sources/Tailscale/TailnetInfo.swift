// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// The tailnet this node is signed in to, from the latest network map, as Go's
/// `ipnstate.TailnetStatus` reports it.
public struct TailnetInfo: Sendable, Equatable {
	/// Control's display name for the tailnet, such as `example.com` or
	/// `user@example.com` (Go's `NetworkMap.Domain`). This is a label and need
	/// not be a DNS name. nil when control has not sent one.
	public let name: String?
	/// The DNS suffix of this node's MagicDNS name, such as `tail1234.ts.net`.
	/// Peer names end in it, so the suffix covers every peer's full name. nil
	/// when this node's name has no suffix.
	public let magicDNSSuffix: String?
	/// Whether control enabled MagicDNS for this node (`DNSConfig.Proxied`).
	public let magicDNSEnabled: Bool
}
