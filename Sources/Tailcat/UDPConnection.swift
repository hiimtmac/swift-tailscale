// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Netstack
public import Tailscale
import Tunnel

/// A connected UDP socket over the tunnel, borrowed within its scope: datagrams
/// go to, and come only from, ``remoteEndpoint``, with their boundaries kept.
/// Go's `ConnPacketConn`, as `Client.DialUDP` and the server's forwarded flows
/// provide it. Datagrams up to 1232 bytes fit the tunnel's 1280-byte MTU.
public struct UDPConnection: ~Copyable, Sendable, NodeScopedSocket {
	public let localEndpoint: SocketEndpoint
	public let remoteEndpoint: SocketEndpoint
	private let raw: Netstack::UDPSocket
	/// The remote as the tunnel carries it, IPv4 inside the NAT64 prefix.
	private let tunnelRemote: UDPEndpoint

	init(
		_ raw: consuming Netstack::UDPSocket,
		localEndpoint: SocketEndpoint,
		remoteEndpoint: SocketEndpoint,
		tunnelRemote: UDPEndpoint
	) {
		self.localEndpoint = localEndpoint
		self.remoteEndpoint = remoteEndpoint
		self.tunnelRemote = tunnelRemote
		self.raw = raw
	}

	/// Share with joined child tasks to send while the owner receives. It does
	/// not extend the connection's lifetime.
	public var sender: UDPConnectionSender { UDPConnectionSender(raw: raw.sender, tunnelRemote: tunnelRemote) }

	/// Queues one datagram for the remote endpoint. Success is local acceptance.
	public borrowing func send(_ bytes: [UInt8]) async throws(NodeError) {
		try await sender.send(bytes)
	}

	/// Share with a joined child task to receive while another sends.
	public var receiver: UDPConnectionReceiver {
		UDPConnectionReceiver(raw: raw.receiver, remoteEndpoint: remoteEndpoint, tunnelRemote: tunnelRemote)
	}

	/// Waits for the next datagram from the remote endpoint; others are
	/// discarded. A positive `maximumLength` returns a prefix and records the
	/// original length in `truncatedLength`.
	public borrowing func receive(maximumLength: Int? = nil) async throws(NodeError) -> Tailscale::UDPDatagram {
		try await receiver.receive(maximumLength: maximumLength)
	}

	package consuming func close() async throws(NodeError) {
		do {
			try await raw.close()
		} catch {
			throw .socket(error)
		}
	}
}

/// Sends on a ``UDPConnection`` from another task; see ``UDPConnection/sender``.
/// Use after the connection's scope ends throws.
public struct UDPConnectionSender: Sendable {
	let raw: Netstack::UDPSocketSender
	let tunnelRemote: UDPEndpoint

	/// Queues one datagram for the connection's remote endpoint.
	public func send(_ bytes: [UInt8]) async throws(NodeError) {
		do {
			try await raw.send(Packet(bytes.span), to: tunnelRemote)
		} catch {
			throw .socket(error)
		}
	}
}

/// Receives on a ``UDPConnection`` from another task; see ``UDPConnection/receiver``.
public struct UDPConnectionReceiver: Sendable {
	let raw: Netstack::UDPSocketReceiver
	let remoteEndpoint: SocketEndpoint
	let tunnelRemote: UDPEndpoint

	/// Waits for the next datagram from the connection's remote endpoint.
	public func receive(maximumLength: Int? = nil) async throws(NodeError) -> Tailscale::UDPDatagram {
		while true {
			let datagram: Netstack::UDPDatagram<[UInt8]>
			do {
				datagram = try await raw.receiveBytes(maximumLength: maximumLength)
			} catch {
				throw .socket(error)
			}
			guard datagram.remote == tunnelRemote else { continue }
			return Tailscale::UDPDatagram(
				payload: datagram.payload,
				remote: remoteEndpoint,
				truncatedLength: datagram.truncatedLength
			)
		}
	}
}
