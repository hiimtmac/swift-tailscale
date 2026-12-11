// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// A Disco ping's answer, like `tailscale ping`: which path carried it and how
/// long the round trip took. Disco pings test reachability and path choice
/// without involving the peer's packet filter.
public struct PingResult: Sendable, Equatable {
	/// How the reply arrived.
	public enum Path: Sendable, Equatable {
		/// Directly over UDP, to this endpoint of the peer.
		case direct(SocketEndpoint)
		/// Through this DERP relay region.
		case relay(region: Int)
	}

	public let peer: NodeInfo
	public let path: Path
	/// Round-trip time from sending the Ping to receiving its Pong.
	public let latency: Duration
}
