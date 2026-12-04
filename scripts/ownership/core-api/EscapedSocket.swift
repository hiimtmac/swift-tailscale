// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// expect-error: Copyable

import Tailscale

struct Application {
	func escape(
		node: TailscaleNode,
		address: SocketEndpoint
	) async throws -> UDPSocket {
		try await node.withUDPSocket(at: address) { socket in socket }
	}
}
