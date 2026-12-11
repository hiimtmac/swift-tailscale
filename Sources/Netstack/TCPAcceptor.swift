// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Copyable accept capability; each accepted connection still has a scoped,
/// unique owner. Supports concurrent handlers within a structured task group.
package struct TCPAcceptor: Sendable {
	let stack: UserspaceStack
	let handle: TCPHandle

	package func accept() async throws(NetstackError) -> TCPStream {
		try await stack.acceptTCPStream(handle)
	}

	package func withConnection<R: Sendable>(
		body: @Sendable (borrowing TCPStream) async throws(NetstackError) -> R
	) async throws(NetstackError) -> R {
		try await stack.withAcceptedTCP(handle, body: body)
	}
}
