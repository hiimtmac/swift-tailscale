// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
import ControlNative
import Keys
import Netstack
import NIOSSL
public import Tailscale
import TransportNative

/// A Tailcat client: connects to one ``Server``, named by its address, over a
/// WireGuard tunnel bootstrapped through the server's DERP relay. NAT traversal
/// then upgrades the path to direct UDP when possible.
///
/// ```swift
/// let client = try Client(address: address)
/// try await withThrowingTaskGroup { services in
///     services.addTask { try await client.run() }
///     let greeting = try await client.withTCPConnection(port: 80) { stream in
///         try await stream.receive()
///     }
///     await client.shutdown()
///     try await services.waitForAll()
/// }
/// ```
public actor Client {
	/// The client's node public key (`nodekey:` text), which servers can allow.
	public nonisolated let publicKey: String
	/// The server's in-tunnel IPv6 address.
	public nonisolated let serverAddress: Tailscale::IPAddress
	nonisolated let localAddress: Tailscale::IPAddress
	nonisolated let serverKey: NodePublicKey
	let runtime: TailcatRuntime

	/// Parses the address; performs no network I/O. An address that names only
	/// a DERP map region is resolved when ``run()`` starts.
	public init(
		address: String,
		configuration: ClientConfiguration = ClientConfiguration(),
		identity: borrowing Identity = Identity()
	) throws(TailcatError) {
		let info: ConnectionInfo
		do {
			info = try ConnectionInfo(parsing: Address(text: address))
		} catch {
			throw .invalidAddress
		}
		guard info.serverDiscoPublicKey != DiscoPublicKey(bytes: .init(repeating: 0)) else {
			throw .legacyAddress
		}
		guard !info.regions.isEmpty || info.regionID != 0 else {
			throw .unknownRegion(0)
		}
		let key = identity.key.clone()
		publicKey = key.publicKey.description
		serverKey = info.serverPublicKey
		serverAddress = Tailscale::IPAddress(info.serverPublicKey.tailcatAddress)
		localAddress = Tailscale::IPAddress(key.publicKey.tailcatAddress)
		runtime = TailcatRuntime(
			role: .client(server: info.serverPublicKey, disco: info.serverDiscoPublicKey),
			key: key,
			presharedKey: info.presharedKey,
			hybrid: info.hybrid,
			relay: (info.regions, info.regionID, configuration.derpMapURL),
			options: configuration.options
		)
	}

	/// Whether `address` decodes as a Tailcat address, as Go's `ParseAddr`
	/// checks; performs no network I/O and builds no client. Legacy addresses
	/// without a disco key still decode, though ``init(address:configuration:identity:)``
	/// rejects them with ``TailcatError/legacyAddress``.
	public static func isValidAddress(_ address: String) -> Bool {
		(try? ConnectionInfo(parsing: Address(text: address))) != nil
	}

	/// Resolves the relay region if the address names only an ID, connects to
	/// the relay and carries tunnel traffic until ``shutdown()`` or cancellation.
	/// Throws a failure; a requested shutdown returns.
	public func run() async throws(TailcatError) {
		try await runtime.run()
	}

	/// Go's `Addr.Resolve`: an equivalent address with the relay details
	/// embedded, so later use needs no DERP map. Like a DNS lookup, it pins the
	/// relay as it was when resolved. Addresses that already embed a region
	/// are returned unchanged; two relay nodes are kept to stay short.
	public static func resolve(
		address: String,
		derpMapURL: String = defaultDERPMapURL
	) async throws(TailcatError) -> String {
		try await resolve(address: address, derpMapURL: derpMapURL, fetcher: .shared)
	}

	static func resolve(
		address: String,
		derpMapURL: String,
		fetcher: DERPMapFetcher
	) async throws(TailcatError) -> String {
		var info: ConnectionInfo
		do {
			info = try ConnectionInfo(parsing: Address(text: address))
		} catch {
			throw .invalidAddress
		}
		guard info.regions.isEmpty else { return address }
		var region = try await RelayRegion.resolve(
			embedded: [],
			regionID: info.regionID,
			derpMapURL: derpMapURL,
			mode: .client,
			trustRoots: .default,
			proxies: ProxyConfiguration.processEnvironment,
			fetcher: fetcher
		)
		// Go Addr.Resolve keeps two relay nodes; the encoder drops STUN-only
		// nodes, so skip them before taking the prefix (Go 54b38e5).
		region.nodes = Array(region.nodes.lazy.filter { !$0.stunOnly }.prefix(2))
		info.regions = [region]
		info.regionID = 0
		return info.address.text
	}

	public func shutdown() async {
		await runtime.shutdown()
	}

	/// Announces this client to the server through DERP and waits for its
	/// acknowledgment, returning the relay round-trip time of the handshake.
	/// Socket operations do this on first use; call it to test connectivity.
	/// After the first acknowledgment it sends one more announcement and returns
	/// at once, as Go's `Ping` does; that announcement readmits this client to a
	/// server restarted with the same identity. Fails with `NodeError.timedOut`
	/// after ten seconds.
	public func ping() async throws(TailcatError) -> Duration {
		do {
			try await runtime.waitUntilRunning()
			return try await runtime.rendezvous(always: true)
		} catch {
			throw await runtime.stoppedFailure(error)
		}
	}

	/// Opens a TCP connection to a port of the server.
	public func withTCPConnection<R: Sendable, E: Error>(
		port: UInt16,
		body: @Sendable (borrowing Tailscale::TCPStream) async throws(E) -> R
	) async throws(SocketScopeError<E>) -> R {
		let stream: Tailscale::TCPStream
		do {
			try await up()
			stream = try await Tailscale::TCPStream(
				runtime.stack.openTCPConnection(
					fromAddress: localAddress.raw,
					to: .init(address: serverAddress.raw, port: port)
				)
			)
		} catch let error as NodeError {
			throw .operation(error)
		} catch {
			throw .operation(.service(error, in: .stack))
		}
		return try await stream.withScope(body: body)
	}

	/// Opens a TCP connection to any address through the server, which must be
	/// an exit node (``Server/withTCPForwarding(body:)``), as Go's
	/// `Client.DialTCP` does. IPv4 destinations travel inside the NAT64 prefix
	/// 64:ff9b::/96; the stream reports them unmapped. A server endpoint
	/// (``serverAddress``) reaches its listeners, like
	/// ``withTCPConnection(port:body:)``.
	public func withTCPConnection<R: Sendable, E: Error>(
		to destination: SocketEndpoint,
		body: @Sendable (borrowing Tailscale::TCPStream) async throws(E) -> R
	) async throws(SocketScopeError<E>) -> R {
		let stream: Tailscale::TCPStream
		do {
			try await up()
			let opened = try await runtime.stack.openTCPConnection(
				fromAddress: localAddress.raw,
				to: .init(address: NAT64.tunnel(destination.address), port: destination.port)
			)
			let local = NAT64.application(opened.localEndpoint)
			stream = Tailscale::TCPStream(opened, localEndpoint: local, remoteEndpoint: destination)
		} catch let error as NodeError {
			throw .operation(error)
		} catch {
			throw .operation(.service(error, in: .stack))
		}
		return try await stream.withScope(body: body)
	}

	/// Opens a connected UDP socket to any address through the server, which
	/// must forward UDP (``Server/withUDPForwarding(body:)``), as Go's
	/// `Client.DialUDP` does; a server endpoint reaches its UDP sockets, like
	/// `Client.DialUDPPort`. IPv4 travels inside the NAT64 prefix. The local
	/// port is a free dynamic port.
	public func withUDPConnection<R: Sendable, E: Error>(
		to destination: SocketEndpoint,
		body: @Sendable (borrowing UDPConnection) async throws(E) -> R
	) async throws(SocketScopeError<E>) -> R {
		let connection: UDPConnection
		do {
			try await up()
			let socket = try await runtime.stack.openUDPSocket(onAddress: localAddress.raw)
			let local = socket.localEndpoint
			connection = UDPConnection(
				socket,
				localEndpoint: NAT64.application(local),
				remoteEndpoint: destination,
				tunnelRemote: .init(address: NAT64.tunnel(destination.address), port: destination.port)
			)
		} catch let error as NodeError {
			throw .operation(error)
		} catch {
			throw .operation(.service(error, in: .stack))
		}
		return try await connection.withScope(body: body)
	}

	/// Binds a UDP socket on the client's tunnel address for datagrams to the
	/// server. Datagrams up to 1232 bytes fit the tunnel's 1280-byte MTU.
	public func withUDPSocket<R: Sendable, E: Error>(
		port: UInt16,
		body: @Sendable (borrowing Tailscale::UDPSocket) async throws(E) -> R
	) async throws(SocketScopeError<E>) -> R {
		let socket: Tailscale::UDPSocket
		do {
			try await up()
			socket = try await Tailscale::UDPSocket(
				runtime.stack.openUDPSocket(at: .init(address: localAddress.raw, port: port))
			)
		} catch let error as NodeError {
			throw .operation(error)
		} catch {
			throw .operation(.service(error, in: .stack))
		}
		return try await socket.withScope(body: body)
	}

	/// Whether packets to the server currently take a direct UDP path; for
	/// interop and benchmark drivers.
	package var usesDirectPath: Bool {
		get async { await runtime.usesDirectPath(to: serverKey) }
	}

	private func up() async throws(NodeError) {
		try await runtime.waitUntilRunning()
		_ = try await runtime.rendezvous()
	}
}
