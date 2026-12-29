// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import PacketFilter

/// Owned, coherent state for downstream consumers. Collection and filter storage
/// use copy-on-write, so retaining a snapshot cannot observe later stream updates.
package struct NetmapSnapshot: Sendable {
	package internal(set) var node: Node? = nil
	package internal(set) var peers: [Int64: Node] = [:]
	package internal(set) var derpMap: DerpMap? = nil
	package internal(set) var packetFilter = MapFilter()
	package internal(set) var dialPlan: ControlDialPlan? = nil
	/// Control’s tailnet label. The MagicDNS suffix comes from the self node.
	package internal(set) var domain: String? = nil
	/// Every profile control sent in this session, by user ID. Go keeps them for
	/// the session too, so a returning peer's user stays known.
	package internal(set) var userProfiles: [Int64: UserProfile] = [:]
	package internal(set) var capabilityGrants = PeerCapabilityGrants()
	/// The latest DNS configuration control sent, replaced whole as Go's
	/// `lastDNSConfig` is; MagicDNS indexes its extra records.
	package internal(set) var dnsConfig: DNSConfig? = nil
	/// Control's latest word on Tailnet Lock: its head, or that the lock is off.
	/// nil until this session reports one.
	package internal(set) var tailnetLock: TKAInfo? = nil

	package init(
		node: Node? = nil,
		peers: [Int64: Node] = [:],
		derpMap: DerpMap? = nil,
		packetFilter: MapFilter = MapFilter(),
		dialPlan: ControlDialPlan? = nil,
		userProfiles: [Int64: UserProfile] = [:],
		capabilityGrants: PeerCapabilityGrants = PeerCapabilityGrants()
	) {
		self.node = node
		self.peers = peers
		self.derpMap = derpMap
		self.packetFilter = packetFilter
		self.dialPlan = dialPlan
		self.userProfiles = userProfiles
		self.capabilityGrants = capabilityGrants
	}
}
