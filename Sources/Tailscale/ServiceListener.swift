// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Go counterpart: tailscale.com v1.106.3 tsnet/tsnet.go (`ServiceListener`).

/// A scoped listener for one port of a Tailscale Service this node hosts.
///
/// It accepts connections to that port on every address control assigns to
/// the Service. Accepted streams have their own joined application scopes;
/// their local endpoint is the Service address the client dialed and their
/// remote endpoint is the client's tailnet address.
public struct ServiceListener: ~Copyable, Sendable, NodeScopedSocket {
	let listener: TCPListener
	/// The Service's name, with its `svc:` prefix, such as `svc:web`.
	public let service: String
	/// The port this listener accepts connections on.
	public let port: UInt16
	/// The Service's MagicDNS name, such as `web.example.ts.net`, or `nil`
	/// when the tailnet has no MagicDNS suffix.
	public let fqdn: String?

	init(
		_ listener: consuming TCPListener,
		service: String,
		port: UInt16,
		fqdn: String?
	) {
		self.listener = listener
		self.service = service
		self.port = port
		self.fqdn = fqdn
	}

	public var acceptor: TCPAcceptor { listener.acceptor }

	public borrowing func withConnection<R: Sendable, E: Error>(
		body: @Sendable (borrowing TCPStream) async throws(E) -> R
	) async throws(SocketScopeError<E>) -> R {
		try await listener.withConnection(body: body)
	}

	package consuming func close() async throws(NodeError) {
		try await listener.close()
	}
}
