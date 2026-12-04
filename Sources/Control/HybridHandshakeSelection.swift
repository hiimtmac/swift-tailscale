// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

extension Node {
	/// Whether a node that supports the hybrid post-quantum handshake uses it
	/// with this peer: Go's `peerUsesHybridHandshakes`. As in Go, only the peer's
	/// own map entry is consulted, not the local node's capabilities. Go calls
	/// the opt-out a temporary rollout switch.
	package var usesHybridHandshakes: Bool {
		cap >= .hybridHandshakes && !has(.disableHybridHandshakes)
	}
}

/// Which peers a runtime configures for tailscale/wireguard-go's hybrid
/// post-quantum handshake (W10). Both peers must agree: there is no fallback.
package enum HybridHandshakeSelection: Sendable, Equatable {
	/// The classic handshake with every peer.
	case never
	/// The hybrid handshake with every peer, as a Tailcat `--hybrid` server and
	/// its clients use.
	case always
	/// Per peer from its control map entry, as Go v1.106 and later select it
	/// (``Node/usesHybridHandshakes``). Only a node that advertises
	/// ``CapabilityVersion/hybridHandshakes`` may use this: its peers
	/// select the handshake from the version it reports.
	case controlMap

	/// The selection for a node advertising `version`.
	package static func advertising(_ version: CapabilityVersion) -> Self {
		version >= .hybridHandshakes ? .controlMap : .never
	}

	package func uses(with peer: Node) -> Bool {
		switch self {
		case .never: false
		case .always: true
		case .controlMap: peer.usesHybridHandshakes
		}
	}
}
