// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
import Keys
import Netstack
public import Tailscale

/// A Tailcat server: listens for clients through a DERP relay over a WireGuard
/// tunnel, without a control plane. Give clients its ``address``.
///
/// Run it as a child task and use its sockets meanwhile:
///
/// ```swift
/// let server = Server(configuration: ServerConfiguration())
/// try await withThrowingTaskGroup { services in
///     services.addTask { try await server.run() }
///     print("Connect to \(try await server.address)")
///     try await server.withTCPListener(port: 80) { listener in
///         try await listener.withConnection { stream in
///             try await stream.writeAll(Array("hello\n".utf8))
///         }
///     }
///     await server.shutdown()
///     try await services.waitForAll()
/// }
/// ```
public actor Server {
	/// The server's node public key (`nodekey:` text).
	public nonisolated let publicKey: String
	/// The server's in-tunnel IPv6 address, derived from its node key.
	public nonisolated let tunnelAddress: Tailscale::IPAddress
	let runtime: TailcatRuntime

	/// Validates nothing over the network and starts no task; ``run()`` does.
	public init(
		configuration: ServerConfiguration,
		identity: borrowing Identity = Identity()
	) {
		let key = identity.key.clone()
		// Go `Server.Start`: a required key missing from the identity (an old or
		// hand-written key file) is generated rather than silently dropped.
		var presharedKey = PresharedKey.zero
		if configuration.usesPresharedKey ?? identity.hasPresharedKey {
			presharedKey = identity.presharedKey == .zero ? .random() : identity.presharedKey
		}
		// Go `Server.Start`: a hybrid server uses, and advertises, 128 bits.
		if configuration.usesHybridHandshake { presharedKey = presharedKey.forHybrid }
		let relay: (regions: [RelayRegion], regionID: Int64, derpMapURL: String)
		switch configuration.relay ?? identity.relay ?? .automatic {
		case .automatic:
			relay = ([], -1, configuration.derpMapURL)
		case .region(let id):
			relay = ([], id, configuration.derpMapURL)
		case .custom(let region):
			relay = ([region], 0, configuration.derpMapURL)
		}
		publicKey = key.publicKey.description
		tunnelAddress = Tailscale::IPAddress(key.publicKey.tailcatAddress)
		let allowClient = configuration.allowClient.map { hook in
			{ @Sendable (key: NodePublicKey) async -> Bool in await hook(key.description) }
		}
		runtime = TailcatRuntime(
			role: .server(allowClient: allowClient),
			key: key,
			presharedKey: presharedKey,
			hybrid: configuration.usesHybridHandshake,
			relay: relay,
			options: configuration.options
		)
	}

	/// Resolves the relay region (fetching the DERP map unless it is custom),
	/// connects to the relay and serves clients until ``shutdown()`` or
	/// cancellation. Throws a failure; a requested shutdown returns.
	public func run() async throws(TailcatError) {
		try await runtime.run()
	}

	/// The address clients connect with, available once ``run()`` has resolved
	/// the relay region; it always embeds the region, as Go's `TailcatAddr`
	/// does. It contains the pre-shared key when one is used: treat it as a secret.
	public var address: String {
		get async throws(TailcatError) {
			do {
				try await runtime.waitUntilRunning()
			} catch {
				throw await runtime.stoppedFailure(error)
			}
			guard let address = await runtime.address else { throw await runtime.stoppedFailure(.stopped) }
			return address
		}
	}

	/// Stops ``run()`` and every socket operation waiting on it.
	public func shutdown() async {
		await runtime.shutdown()
	}

	/// Listens on a TCP port of the server's tunnel address. Connections to a
	/// port without a listener are refused.
	public func withTCPListener<R: Sendable, E: Error>(
		port: UInt16,
		body: @Sendable (borrowing Tailscale::TCPListener) async throws(E) -> R
	) async throws(SocketScopeError<E>) -> R {
		let listener: Tailscale::TCPListener
		do {
			try await runtime.waitUntilRunning()
			listener = try await Tailscale::TCPListener(
				runtime.stack.openTCPListener(at: .init(address: tunnelAddress.raw, port: port))
			)
		} catch let error as NodeError {
			throw .operation(error)
		} catch {
			throw .operation(.service(error, in: .stack))
		}
		return try await listener.withScope(body: body)
	}

	/// Listens on every port of the server's tunnel address that has no
	/// listener of its own, as Go's `Server.OnTCP` serves every port. Accepted
	/// streams' `localEndpoint` carries the port the client dialed; the
	/// listener's own `localEndpoint` has port 0. Listeners opened with
	/// ``withTCPListener(port:body:)`` keep their ports.
	public func withTCPListenerOnAllPorts<R: Sendable, E: Error>(
		body: @Sendable (borrowing Tailscale::TCPListener) async throws(E) -> R
	) async throws(SocketScopeError<E>) -> R {
		let listener: Tailscale::TCPListener
		do {
			try await runtime.waitUntilRunning()
			listener = try await Tailscale::TCPListener(
				runtime.stack.openTCPCatchAllListener(.unlistened(tunnelAddress.raw))
			)
		} catch let error as NodeError {
			throw .operation(error)
		} catch {
			throw .operation(.service(error, in: .stack))
		}
		return try await listener.withScope(body: body)
	}

	/// Makes the server an exit node for TCP while `body` runs: clients'
	/// connections to destinations other than the server, opened with
	/// ``Client/withTCPConnection(to:body:)``, are accepted through the
	/// forwarder, as Go's `Server.OnTCPForward` receives them. The packet filter
	/// admits forwarded TCP only while a forwarding scope is open; the
	/// application decides what to dial for each connection.
	public func withTCPForwarding<R: Sendable, E: Error>(
		body: @Sendable (TCPForwarder) async throws(E) -> R
	) async throws(SocketScopeError<E>) -> R {
		let listener: Netstack::TCPListener
		do {
			try await runtime.waitUntilRunning()
			listener = try await runtime.stack.openTCPCatchAllListener(.forwarded)
		} catch let error as NodeError {
			throw .operation(error)
		} catch {
			throw .operation(.service(error, in: .stack))
		}
		let forwarder = TCPForwarder(raw: listener.acceptor)
		let outcome = await withForwarding(tcp: true) { () async throws(E) -> R in try await body(forwarder) }
		var closeFailure: NodeError?
		do {
			try await listener.close()
		} catch {
			closeFailure = .socket(error)
		}
		return try Self.finish(outcome, closeFailure: closeFailure)
	}

	/// Makes the server an exit node for UDP while `body` runs: each client
	/// endpoint sending to a destination other than the server, with
	/// ``Client/withUDPConnection(to:body:)``, opens a flow, as Go's
	/// `Server.OnUDPForward` receives them.
	public func withUDPForwarding<R: Sendable, E: Error>(
		body: @Sendable (UDPForwarder) async throws(E) -> R
	) async throws(SocketScopeError<E>) -> R {
		let acceptor: Netstack::UDPFlowAcceptor
		do {
			try await runtime.waitUntilRunning()
			acceptor = try await runtime.stack.openUDPFlowAcceptor()
		} catch let error as NodeError {
			throw .operation(error)
		} catch {
			throw .operation(.service(error, in: .stack))
		}
		let outcome = await withForwarding(tcp: false) { () async throws(E) -> R in
			try await body(UDPForwarder(raw: acceptor))
		}
		await acceptor.close()
		return try Self.finish(outcome)
	}

	private enum ForwardingOutcome<R, E: Error> {
		/// The filter could not be widened, so `body` did not run.
		case openFailed(NodeError)
		/// `body` ran; `cleanup` is the error from narrowing the filter again.
		case finished(Result<R, E>, cleanup: NodeError?)
	}

	/// Widens the packet filter for the scope of `body`, then narrows it.
	private func withForwarding<R: Sendable, E: Error>(
		tcp: Bool,
		body: () async throws(E) -> R
	) async -> ForwardingOutcome<R, E> {
		do throws(NodeError) {
			try await runtime.forwarding(tcp: tcp, opened: true)
		} catch {
			return .openFailed(error)
		}
		let result: Result<R, E>
		do throws(E) {
			result = try await .success(body())
		} catch {
			result = .failure(error)
		}
		do throws(NodeError) {
			try await runtime.forwarding(tcp: tcp, opened: false)
		} catch {
			return .finished(result, cleanup: error)
		}
		return .finished(result, cleanup: nil)
	}

	/// The scope outcome, reported as ``SocketScopeError`` does for sockets.
	/// A forwarding cleanup error takes precedence over `closeFailure`.
	private static func finish<R, E: Error>(
		_ outcome: ForwardingOutcome<R, E>,
		closeFailure: NodeError? = nil
	) throws(SocketScopeError<E>) -> R {
		switch outcome {
		case .openFailed(let error):
			throw .operation(error)
		case .finished(let result, let cleanup):
			switch (result, cleanup ?? closeFailure) {
			case (.success(let value), nil): return value
			case (.success, let cleanup?): throw .operation(cleanup)
			case (.failure(let failure), nil): throw .body(failure)
			case (.failure(let failure), let cleanup?): throw .bodyAndCleanup(body: failure, cleanup: cleanup)
			}
		}
	}

	/// Binds a UDP port of the server's tunnel address.
	public func withUDPSocket<R: Sendable, E: Error>(
		port: UInt16,
		body: @Sendable (borrowing Tailscale::UDPSocket) async throws(E) -> R
	) async throws(SocketScopeError<E>) -> R {
		let socket: Tailscale::UDPSocket
		do {
			try await runtime.waitUntilRunning()
			socket = try await Tailscale::UDPSocket(
				runtime.stack.openUDPSocket(at: .init(address: tunnelAddress.raw, port: port))
			)
		} catch let error as NodeError {
			throw .operation(error)
		} catch {
			throw .operation(.service(error, in: .stack))
		}
		return try await socket.withScope(body: body)
	}

	/// The node public key of the connected client at `endpoint`, the remote
	/// endpoint of an accepted stream or datagram. The tunnel has already
	/// authenticated the client by this key.
	public func clientPublicKey(for endpoint: SocketEndpoint) async -> String? {
		await runtime.peerKey(for: endpoint.address.raw)?.description
	}

	/// The node public keys of connected clients.
	public var clientPublicKeys: [String] {
		get async { await runtime.clientKeys.map(\.description).sorted() }
	}

	/// Forgets a connected client and stops routing its traffic. Its connections
	/// stall rather than reset. Nothing stops it from connecting again, so first
	/// make `allowClient` reject it. Returns whether it was connected.
	public func disconnectClient(_ publicKey: String) async -> Bool {
		guard let key = try? NodePublicKey(text: publicKey) else { return false }
		return await runtime.disconnect(key)
	}
}
