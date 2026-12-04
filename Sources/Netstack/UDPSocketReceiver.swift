// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Copyable receive capability for joined child tasks while the socket's owner
/// keeps its scope; like ``UDPSocketSender``, it cannot extend or reopen the
/// socket, and after the scope ends receives fail with invalidSocket.
package struct UDPSocketReceiver: Sendable {
	let stack: UserspaceStack
	let handle: UDPSocketHandle

	package func receiveBytes(maximumLength: Int? = nil) async throws(NetstackError) -> UDPDatagram<[UInt8]> {
		try await stack.receiveUDPBytes(handle, maximumLength: maximumLength)
	}
}
