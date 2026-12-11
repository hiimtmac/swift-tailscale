// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// A receive capability invalidated when the owning stream scope closes.
package struct TCPStreamReceiver: Sendable {
	let stack: UserspaceStack
	let handle: TCPHandle

	package func receiveBytes(maximumLength: Int? = nil) async throws(NetstackError) -> [UInt8]? {
		try await stack.receiveTCPBytes(handle, maximumLength: maximumLength)
	}

	package func receive<Buffer: SocketReceiveBuffer & ~Copyable>(
		as type: Buffer.Type,
		maximumLength: Int
	) async throws(NetstackError) -> Buffer? {
		try await stack.readTCP(handle, maximumLength: maximumLength, as: type)
	}

	/// Waits for the peer's FIN or a reset without receiving. It may run
	/// alongside the stream's one receiving task.
	package func waitForReceiveClosed() async throws(NetstackError) {
		try await stack.waitForTCPReceiveClosed(handle)
	}
}
