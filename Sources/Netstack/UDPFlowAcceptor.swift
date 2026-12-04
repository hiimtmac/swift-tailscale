// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Copyable accept capability for forwarded UDP flows, shareable
/// with joined child tasks like ``TCPAcceptor``. Each flow is a socket bound to
/// the destination the client addressed and receiving only that client's
/// datagrams; replies sent to the client carry the destination as source.
package struct UDPFlowAcceptor: Sendable {
	let stack: UserspaceStack
	let handle: UDPFlowAcceptorHandle

	/// Waits for a new flow and transfers its socket, whose first datagram is
	/// queued, with the client it is connected to. The caller must close it.
	package func accept() async throws(NetstackError) -> UDPFlow {
		try await stack.acceptUDPFlow(handle)
	}

	/// Closes the acceptor and the flows it has not handed out.
	package func close() async {
		await stack.closeUDPFlowAcceptor(handle)
	}

	/// Waits for a new flow and lends its socket; the first datagram is queued.
	/// The flow closes when `body` returns, throws or is cancelled.
	package func withFlow<R: Sendable>(
		body: @Sendable (borrowing UDPSocket) async throws(NetstackError) -> R
	) async throws(NetstackError) -> R {
		let flow = try await stack.acceptUDPFlow(handle)
		let socket = flow.socket
		do {
			let result = try await body(socket)
			try? await socket.close()
			return result
		} catch {
			try? await socket.close()
			throw error
		}
	}
}

/// An accepted forwarded flow: its socket, bound to the destination, and the
/// client it is connected to.
package struct UDPFlow: ~Copyable, Sendable {
	package let socket: UDPSocket
	package let client: UDPEndpoint

	/// The socket, for owners outside this module, which cannot move it out.
	package consuming func takeSocket() -> UDPSocket {
		socket
	}
}
