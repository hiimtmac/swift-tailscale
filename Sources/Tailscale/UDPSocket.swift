// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Netstack

/// A unique socket borrowed within withUDPSocket. Scope exit closes it once
/// and discards any unsent datagrams; send success is local queue acceptance.
public struct UDPSocket: ~Copyable, Sendable, NodeScopedSocket {
	let raw: Netstack::UDPSocket
	let lifetime: SocketLifetime
	public let localEndpoint: SocketEndpoint

	package init(_ raw: consuming Netstack::UDPSocket, lifetime: SocketLifetime = .permanent) {
		self.lifetime = lifetime
		localEndpoint = SocketEndpoint(address: IPAddress(raw.localEndpoint.address), port: raw.localEndpoint.port)
		self.raw = raw
	}

	public var sender: UDPSocketSender { UDPSocketSender(raw: raw.sender, lifetime: lifetime) }

	/// Accepts the entire message into the local stack. Success does not promise
	/// remote delivery. Failures after acceptance are observed through the node.
	public borrowing func send(
		_ bytes: [UInt8],
		to remote: SocketEndpoint
	) async throws(NodeError) {
		try await sender.send(bytes, to: remote)
	}

	public borrowing func receive(maximumLength: Int? = nil) async throws(NodeError) -> UDPDatagram {
		do {
			let datagram = try await raw.receiveBytes(maximumLength: maximumLength)
			return UDPDatagram(
				payload: datagram.payload,
				remote: SocketEndpoint(address: IPAddress(datagram.remote.address), port: datagram.remote.port),
				truncatedLength: datagram.truncatedLength
			)
		} catch {
			throw lifetime.error(error)
		}
	}

	package consuming func close() async throws(NodeError) {
		do {
			try await raw.close()
		} catch {
			throw lifetime.error(error)
		}
	}
}
