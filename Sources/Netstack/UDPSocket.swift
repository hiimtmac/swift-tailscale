// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Tunnel

/// A borrowed, uniquely owned socket capability inside withUDPSocket. Its stack
/// closes the socket when the body finishes, throws or is cancelled.
package struct UDPSocket: ~Copyable, Sendable {
	package let localEndpoint: UDPEndpoint
	private let stack: UserspaceStack
	private let handle: UDPSocketHandle

	init(
		stack: UserspaceStack,
		handle: UDPSocketHandle,
		local: UDPEndpoint
	) {
		self.stack = stack
		self.handle = handle
		localEndpoint = local
	}

	/// Share sending with child tasks while this unique owner receives messages.
	package var sender: UDPSocketSender { UDPSocketSender(stack: stack, handle: handle) }

	/// Share receiving with a child task; see ``UDPSocketReceiver``.
	package var receiver: UDPSocketReceiver { UDPSocketReceiver(stack: stack, handle: handle) }

	package consuming func close() async throws(NetstackError) {
		try await stack.closeUDPSocket(handle)
	}

	/// Success accepts the entire datagram into local buffering, including an
	/// empty datagram. It does not acknowledge delivery by the remote application.
	package borrowing func send(
		_ payload: consuming Packet,
		to remote: UDPEndpoint
	) async throws(NetstackError) {
		try await stack.sendUDP(handle, payload: payload, to: remote)
	}

	/// Wait for a datagram. nil maximumLength retains the full message; a positive
	/// maximum returns its prefix and original length when truncation was needed.
	package borrowing func receive(maximumLength: Int? = nil) async throws(NetstackError) -> UDPDatagram<Packet> {
		try await stack.receiveUDP(handle, maximumLength: maximumLength)
	}

	package borrowing func receiveBytes(maximumLength: Int? = nil) async throws(NetstackError) -> UDPDatagram<[UInt8]> {
		try await stack.receiveUDPBytes(handle, maximumLength: maximumLength)
	}
}
