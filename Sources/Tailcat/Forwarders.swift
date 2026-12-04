// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Netstack
public import Tailscale

/// Accepts the TCP connections clients open through an exit-node server to
/// other destinations; see ``Server/withTCPForwarding(body:)``. Copyable, so
/// joined child tasks can accept concurrently.
public struct TCPForwarder: Sendable {
	let raw: Netstack::TCPAcceptor

	/// Waits for a connection and lends its stream until `body` returns. The
	/// stream's `localEndpoint` is the destination the client addressed, IPv4
	/// unmapped from the tunnel's NAT64 prefix; `remoteEndpoint` is the client.
	public func withConnection<R: Sendable, E: Error>(
		body: @Sendable (borrowing Tailscale::TCPStream) async throws(E) -> R
	) async throws(SocketScopeError<E>) -> R {
		let stream: Tailscale::TCPStream
		do {
			let accepted = try await raw.accept()
			let destination = NAT64.application(accepted.localEndpoint)
			let client = NAT64.application(accepted.remoteEndpoint)
			stream = Tailscale::TCPStream(accepted, localEndpoint: destination, remoteEndpoint: client)
		} catch {
			throw .operation(.socket(error))
		}
		return try await stream.withScope(body: body)
	}
}

/// Accepts UDP flows clients send through an exit-node server to other
/// destinations; see ``Server/withUDPForwarding(body:)``. A flow is one client
/// endpoint and one destination, as Go's per-flow handlers see them.
public struct UDPForwarder: Sendable {
	let raw: Netstack::UDPFlowAcceptor

	/// Waits for a new flow and lends it until `body` returns; its first
	/// datagram is waiting. The connection's `localEndpoint` is the destination
	/// the client addressed and `remoteEndpoint` the client, so replies sent on
	/// it come from the destination. Flows have no end signal and this library
	/// never ends one: end `withFlow` after your own idle period (Go closes a flow
	/// after `DefaultUDPIdleTimeout`, two minutes without traffic).
	public func withFlow<R: Sendable, E: Error>(
		body: @Sendable (borrowing UDPConnection) async throws(E) -> R
	) async throws(SocketScopeError<E>) -> R {
		let connection: UDPConnection
		do {
			let flow = try await raw.accept()
			let client = flow.client
			let destination = flow.socket.localEndpoint
			connection = UDPConnection(
				flow.takeSocket(),
				localEndpoint: NAT64.application(destination),
				remoteEndpoint: NAT64.application(client),
				tunnelRemote: client
			)
		} catch {
			throw .operation(.socket(error))
		}
		return try await connection.withScope(body: body)
	}
}
