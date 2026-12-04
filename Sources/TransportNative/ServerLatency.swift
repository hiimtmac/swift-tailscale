// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import NIOCore

package struct ServerLatency: Sendable {
	package let latency: Duration
	package let remote: SocketAddress

	package init(
		latency: Duration,
		remote: SocketAddress
	) {
		self.latency = latency
		self.remote = remote
	}
}
