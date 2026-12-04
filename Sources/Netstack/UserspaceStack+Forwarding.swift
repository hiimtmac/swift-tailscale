// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Exit-node forwarding for Tailcat servers: gVisor's per-flow TCP
// and UDP handlers as Go Tailcat e00cdde installs them (tailcat.go).

package import BART

extension UserspaceStack {
	/// Keeps a catch-all listener open for the scope: it accepts connections
	/// that no listener or connection owns within `scope`. Accepted streams'
	/// local endpoints are the destinations their clients addressed.
	package func withTCPCatchAllListener<R: Sendable>(
		_ scope: TCPCatchAllScope,
		body: @Sendable (borrowing TCPListener) async throws(NetstackError) -> R
	) async throws(NetstackError) -> R {
		try await waitForRunner()
		let handle = try interface.listenTCPCatchAll(scope)
		defer {
			do {
				try interface.closeTCPListener(handle)
			} catch {
				// Global stack shutdown has already released the listener.
			}
			tcpChanged()
		}
		let local = interface.tcpListeners[handle.index].local
		return try await body(TCPListener(stack: self, handle: handle, local: local))
	}

	/// Keeps a forwarded-UDP flow acceptor open for the scope. Needs
	/// ``NetstackConfiguration/forwarding``.
	package func withUDPFlowAcceptor<R: Sendable>(
		body: @Sendable (UDPFlowAcceptor) async throws(NetstackError) -> R
	) async throws(NetstackError) -> R {
		try await waitForRunner()
		let handle = try interface.openUDPFlowAcceptor()
		defer {
			if !isClosed { try? interface.closeUDPFlowAcceptor(handle) }
			signalSocketChange()
		}
		return try await body(UDPFlowAcceptor(stack: self, handle: handle))
	}

	/// The owned form of ``withTCPCatchAllListener(_:body:)``: the caller must
	/// close the listener after its scope.
	package func openTCPCatchAllListener(_ scope: TCPCatchAllScope) async throws(NetstackError) -> TCPListener {
		try await waitForRunner()
		let handle = try interface.listenTCPCatchAll(scope)
		return TCPListener(stack: self, handle: handle, local: interface.tcpListeners[handle.index].local)
	}

	/// The owned form of ``withUDPFlowAcceptor(body:)``: the caller must close it.
	package func openUDPFlowAcceptor() async throws(NetstackError) -> UDPFlowAcceptor {
		try await waitForRunner()
		return try UDPFlowAcceptor(stack: self, handle: interface.openUDPFlowAcceptor())
	}

	func closeUDPFlowAcceptor(_ handle: UDPFlowAcceptorHandle) {
		guard !isClosed else { return }
		try? interface.closeUDPFlowAcceptor(handle)
		signalSocketChange()
	}

	/// Binds a UDP socket on a free dynamic port of `address`.
	package func openUDPSocket(onAddress address: IPAddress) async throws(NetstackError) -> UDPSocket {
		try await waitForRunner()
		let port = try interface.ephemeralUDPPort(on: address)
		return try await openUDPSocket(at: UDPEndpoint(address: address, port: port))
	}

	func acceptUDPFlow(
		_ acceptor: UDPFlowAcceptorHandle
	) async throws(NetstackError) -> UDPFlow {
		while true {
			try checkSocketOperation()
			if let flow = try interface.acceptUDPFlow(acceptor) {
				return UDPFlow(
					socket: UDPSocket(stack: self, handle: flow.handle, local: flow.local),
					client: flow.remote
				)
			}
			await waitForSocketChange()
		}
	}
}
