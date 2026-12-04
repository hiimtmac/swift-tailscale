// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Netstack

/// A scoped listener. Accepted streams have their own joined application scopes.
public struct TCPListener: ~Copyable, Sendable, NodeScopedSocket {
	let raw: Netstack::TCPListener
	let lifetime: SocketLifetime
	public let localEndpoint: SocketEndpoint

	package init(_ raw: consuming Netstack::TCPListener, lifetime: SocketLifetime = .permanent) {
		self.lifetime = lifetime
		localEndpoint = SocketEndpoint(address: IPAddress(raw.localEndpoint.address), port: raw.localEndpoint.port)
		self.raw = raw
	}

	public var acceptor: TCPAcceptor { TCPAcceptor(raw: raw.acceptor, lifetime: lifetime) }

	public borrowing func withConnection<R: Sendable, E: Error>(
		body: @Sendable (borrowing TCPStream) async throws(E) -> R
	) async throws(SocketScopeError<E>) -> R {
		try await acceptor.withConnection(body: body)
	}

	package consuming func close() async throws(NodeError) {
		do {
			try await raw.close()
		} catch {
			throw lifetime.error(error)
		}
	}
}
