// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
import Control
import Dataplane
import DataplaneNative
import Keys

/// An immutable metadata snapshot. Retaining it does not retain a live peer.
public struct NodeInfo: Sendable, Equatable {
	public let id: Int64
	public let stableID: String
	public let hostname: String
	public let tailnet: String?
	public let capabilityVersion: Int
	public let capabilities: [String: [String]]
	public let tags: [String]
	public let status: NodeStatus
	public let ipv4Address: IPAddress?
	public let ipv6Address: IPAddress?
	/// Public keys use the reference's purpose-prefixed text encodings.
	public let nodeKey: String
	public let machineKey: String?
	public let discoKey: String?
	/// Exact RFC3339 text retains the control plane's fractional precision.
	public let nodeKeyExpiry: String?
	public let tailnetLockKeySignature: [UInt8]?
	/// Every prefix the peer accepts traffic for, as advertised by control. Subnet
	/// and exit routes are listed even when this node does not route to them;
	/// see ``NodeConfiguration/acceptsSubnetRoutes``.
	public let acceptedRoutes: [IPPrefix]
	public let underlayAddresses: [String]
	/// The node's home DERP region ID, comparable with ``NetworkReport/homeRegion``.
	public let derpRegion: Int?
	/// The device's owner, from control's user profiles; nil until control has
	/// sent that profile. For this node, it is the account the node is signed in as.
	public let user: UserInfo?

	init(
		_ node: Control::Node,
		observedAt: Duration,
		status: NodeStatus? = nil,
		user: UserInfo? = nil
	) {
		let projection = PeerNode(node)
		id = node.id
		stableID = node.stableId
		hostname = projection.hostname
		tailnet = projection.fqdn.map { String($0.dropFirst(projection.hostname.count + 1)) }
		capabilityVersion = Int(node.cap.rawValue)
		capabilities = node.capMap.values.mapValues { $0.map(\.text) }
		tags = node.tags ?? []
		self.status = status ?? NodeStatus(online: node.online, lastSeen: node.lastSeen?.text, observedAt: observedAt)
		ipv4Address = node.addresses.first(where: { $0.prefix.address.isIPv4 }).map { IPAddress($0.prefix.address) }
		ipv6Address = node.addresses.first(where: { !$0.prefix.address.isIPv4 }).map { IPAddress($0.prefix.address) }
		nodeKey = node.key.description
		machineKey = node.machine == MachinePublicKey(bytes: .init(repeating: 0)) ? nil : node.machine.description
		discoKey = node.discoKey == DiscoPublicKey(bytes: .init(repeating: 0)) ? nil : node.discoKey.description
		nodeKeyExpiry = node.keyExpiry == .zero ? nil : node.keyExpiry.text
		tailnetLockKeySignature = node.keySignature?.bytes
		acceptedRoutes = projection.acceptedRoutes.map(IPPrefix.init)
		underlayAddresses = node.endpoints.map(\.text)
		derpRegion = projection.derpRegion.map(Int.init)
		self.user = user
	}

	/// The MagicDNS name, `host.tailnet.ts.net`, as used in URLs and certificate
	/// names. Pass `trailingDot: true` for the absolute DNS form ending in `.`.
	public func fullyQualifiedName(trailingDot: Bool = false) -> String {
		hostname + (tailnet.map { "." + $0 } ?? "") + (trailingDot ? "." : "")
	}
}
