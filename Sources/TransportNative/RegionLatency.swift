// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import NIOCore

package struct RegionLatency: Sendable, Equatable {
	package let latency: Duration
	package let id: Int
	// Rust uses -v4 even when the successful connection used IPv6.
	package var latencyMapKey: String { "\(id)-v4" }
	package let connectedRemote: SocketAddress

	package init(
		latency: Duration,
		id: Int,
		connectedRemote: SocketAddress
	) {
		self.latency = latency
		self.id = id
		self.connectedRemote = connectedRemote
	}
}
