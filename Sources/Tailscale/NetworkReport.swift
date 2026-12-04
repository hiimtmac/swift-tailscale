// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// What this node has measured about its network, like `tailscale netcheck`:
/// latency to each DERP relay region and its public UDP address.
public struct NetworkReport: Sendable, Equatable {
	/// One relay region's measured latency.
	public struct RegionLatency: Sendable, Equatable {
		public let id: Int
		/// Control's short region code, such as `nyc`.
		public let code: String
		public let name: String
		public let latency: Duration
	}

	/// Measured regions, fastest first.
	public let regions: [RegionLatency]
	/// The region this node uses as its DERP home, where peers reach it by relay.
	public let homeRegion: Int?
	/// This node's public IPv4 address and UDP port as a STUN server last saw
	/// them; nil until a STUN server has answered, as when UDP is blocked.
	public let publicEndpoint: SocketEndpoint?
	/// Whether this node has an IPv6 UDP socket for direct paths.
	public let ipv6: Bool
}
