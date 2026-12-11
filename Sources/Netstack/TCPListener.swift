// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package struct TCPListener: ~Copyable, Sendable {
	package let localEndpoint: TCPEndpoint
	private let stack: UserspaceStack
	private let handle: TCPHandle

	init(
		stack: UserspaceStack,
		handle: TCPHandle,
		local: TCPEndpoint
	) {
		self.stack = stack
		self.handle = handle
		localEndpoint = local
	}

	/// Share accepting with joined child tasks; stale capabilities cannot reopen
	/// this listener after its owning scope ends.
	package var acceptor: TCPAcceptor { TCPAcceptor(stack: stack, handle: handle) }

	package consuming func close() async throws(NetstackError) {
		try await stack.closeTCPListener(handle)
	}

	package borrowing func withConnection<R: Sendable>(
		body: @Sendable (borrowing TCPStream) async throws(NetstackError) -> R
	) async throws(NetstackError) -> R {
		try await stack.withAcceptedTCP(handle, body: body)
	}
}
