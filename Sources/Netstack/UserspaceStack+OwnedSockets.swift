// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import BART
import Tunnel

extension UserspaceStack {
	/// Ownership transfers to the package facade, which must close the socket
	/// after its borrowed application scope, including cancellation and failure.
	package func openUDPSocket(at local: UDPEndpoint) async throws(NetstackError) -> UDPSocket {
		try await waitForRunner()
		let handle = try interface.bindUDP(local)
		return UDPSocket(stack: self, handle: handle, local: local)
	}

	func closeUDPSocket(_ handle: UDPSocketHandle) throws(NetstackError) {
		// Global stack shutdown has already released every socket.
		guard !isClosed else { return }
		try interface.closeUDP(handle)
		signalSocketChange()
	}

	package func openTCPListener(at local: TCPEndpoint) async throws(NetstackError) -> TCPListener {
		try await waitForRunner()
		let handle = try interface.listenTCP(at: local)
		return TCPListener(stack: self, handle: handle, local: local)
	}

	func closeTCPListener(_ handle: TCPHandle) throws(NetstackError) {
		guard !isClosed else { return }
		try interface.closeTCPListener(handle)
		tcpChanged()
	}

	/// Connects from a free dynamic port on `address`; see `ephemeralTCPPort(on:)`.
	package func openTCPConnection(
		fromAddress address: IPAddress,
		to remote: TCPEndpoint
	) async throws(NetstackError) -> TCPStream {
		try await waitForRunner()
		let port = try interface.ephemeralTCPPort(on: address)
		return try await openTCPConnection(from: TCPEndpoint(address: address, port: port), to: remote)
	}

	package func openTCPConnection(
		from local: TCPEndpoint,
		to remote: TCPEndpoint
	) async throws(NetstackError) -> TCPStream {
		try await waitForRunner()
		let handle = try interface.connectTCP(from: local, to: remote)
		tcpChanged()
		do throws(NetstackError) {
			while true {
				try checkSocketOperation()
				switch try interface.tcpState(handle) {
				case .established:
					return TCPStream(stack: self, handle: handle, local: local, remote: remote)
				case .synSent, .synReceived: await waitForSocketChange(.connect(handle))
				default: throw interface.tcpTimedOut(handle) ? .timedOut : .connectionReset
				}
			}
		} catch {
			releaseTCPStream(handle)
			throw error
		}
	}

	func acceptTCPStream(_ listener: TCPHandle) async throws(NetstackError) -> TCPStream {
		while true {
			try checkSocketOperation()
			if let handle = try interface.acceptTCP(listener) {
				do {
					let (local, remote) = try interface.endpointsTCP(handle)
					return TCPStream(stack: self, handle: handle, local: local, remote: remote)
				} catch {
					releaseTCPStream(handle)
					throw error
				}
			}
			wake?.yield()
			await waitForSocketChange(.accept(listener))
		}
	}

	func releaseTCPStream(_ handle: TCPHandle) {
		guard !isClosed else { return }
		interface.releaseTCP(handle)
		tcpChanged()
	}
}
