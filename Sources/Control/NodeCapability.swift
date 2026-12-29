// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// A node attribute control sets in a node's capability map: Go's
/// `tailcfg/nodecap`. Names describe vocabulary; the consumer of each one
/// owns its behavior. Grants between peers are ``PeerCapability``.
package struct NodeCapability: Hashable, Sendable {
	package let name: String

	package init(_ name: String) {
		self.name = name
	}

	/// `DisableHybridHandshakes`: keep the classic WireGuard handshake with this
	/// peer (capability version 152; ``Node/usesHybridHandshakes``).
	package static let disableHybridHandshakes = Self("https://tailscale.com/cap/disable-hybrid-handshakes")
	/// `DisableUDPGRO`: keep this node's UDP receive aggregation off (140).
	package static let disableUDPReceiveAggregation = Self("disable-udp-gro")
	/// `DisableUDPGSO`: keep this node's UDP segmentation off (140).
	package static let disableUDPSegmentation = Self("disable-udp-gso")
	/// `NeverGSOEqualTail`: end equal-length segmentation runs with a sentinel (141).
	package static let neverSegmentEqualTail = Self("never-gso-equal-tail")
	/// `DisableUPnP`: create no port mapping through UPnP.
	package static let disableUPnP = Self("debug-disable-upnp")
	/// `TailnetLock`: control lets this node take part in Tailnet Lock.
	package static let tailnetLock = Self("https://tailscale.com/cap/tailnet-lock")
}

extension Node {
	/// Whether this map entry carries `capability`. Go's `NodeCapMap.Contains`
	/// checks presence, so a null or empty value counts.
	package func has(_ capability: NodeCapability) -> Bool {
		capMap.values[capability.name] != nil
	}
}
