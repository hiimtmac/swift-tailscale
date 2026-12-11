// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Tunnel

/// A copyable send capability for structured child tasks. This does not own or
/// close the socket. After the owning scope ends, sends fail with invalidSocket
/// (or closed when the entire stack has stopped).
package struct UDPSocketSender: Sendable {
	private let stack: UserspaceStack
	private let handle: UDPSocketHandle

	init(
		stack: UserspaceStack,
		handle: UDPSocketHandle
	) {
		self.stack = stack
		self.handle = handle
	}

	package func send(
		_ payload: consuming Packet,
		to remote: UDPEndpoint
	) async throws(NetstackError) {
		try await stack.sendUDP(handle, payload: payload, to: remote)
	}
}
