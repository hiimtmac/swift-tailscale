// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Netstack
import Tunnel

/// Share with joined child tasks to send while the owner receives. It does not
/// extend socket lifetime; use after scope exit throws invalidSocket or stopped.
public struct UDPSocketSender: Sendable {
	let raw: Netstack::UDPSocketSender
	let lifetime: SocketLifetime

	public func send(
		_ bytes: [UInt8],
		to remote: SocketEndpoint
	) async throws(NodeError) {
		do {
			try await raw.send(Packet(bytes.span), to: .init(address: remote.address.raw, port: remote.port))
		} catch {
			throw lifetime.error(error)
		}
	}
}
