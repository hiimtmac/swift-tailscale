// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Tunnel

/// A unique stream borrowed inside its stack-managed scope. End of input is
/// nil; reset is a typed error. Sending may accept only a prefix of the bytes.
package struct TCPStream: ~Copyable, Sendable {
	package let localEndpoint: TCPEndpoint
	package let remoteEndpoint: TCPEndpoint
	private let stack: UserspaceStack
	private let handle: TCPHandle

	init(
		stack: UserspaceStack,
		handle: TCPHandle,
		local: TCPEndpoint,
		remote: TCPEndpoint
	) {
		self.stack = stack
		self.handle = handle
		localEndpoint = local
		remoteEndpoint = remote
	}

	package var sender: TCPStreamSender { TCPStreamSender(stack: stack, handle: handle) }
	package var receiver: TCPStreamReceiver { TCPStreamReceiver(stack: stack, handle: handle) }

	package borrowing func setNoDelay(_ enabled: Bool) async throws(NetstackError) {
		try await stack.setTCPNoDelay(handle, enabled: enabled)
	}

	package consuming func close() async {
		await stack.releaseTCPStream(handle)
	}

	package borrowing func send(_ bytes: borrowing Packet) async throws(NetstackError) -> Int {
		try await stack.sendTCP(handle, bytes: bytes)
	}

	package borrowing func receive(maximumLength: Int? = nil) async throws(NetstackError) -> Packet? {
		try await stack.receiveTCP(handle, maximumLength: maximumLength)
	}

	package borrowing func receiveBytes(maximumLength: Int? = nil) async throws(NetstackError) -> [UInt8]? {
		try await stack.receiveTCPBytes(handle, maximumLength: maximumLength)
	}

	/// Queue FIN after already buffered data. Receiving remains available. This
	/// acknowledges local shutdown, not receipt of FIN by the peer.
	package borrowing func finishSending() async throws(NetstackError) {
		try await stack.finishSendingTCP(handle)
	}
}
