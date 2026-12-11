// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

public import Logging
public import NIOCore
import NIOPosix
public import Tailscale

/// A single-use, authenticated loopback listener on an independently owned node.
/// Start `run` in a child task. Cancellation or `shutdown` joins accepted work;
/// neither operation shuts down the supplied node or event-loop group.
public actor LocalProxy {
	public nonisolated let credentials: ProxyCredentials
	public nonisolated let protocolKind: ProxyProtocol
	public nonisolated let maximumConnections: Int
	public nonisolated let handshakeTimeout: Duration
	public nonisolated let dialTimeout: Duration
	private let connections: ProxyConnections
	private var started = false
	private var stopped = false
	private var running = false
	private var listener: any Channel?
	private var completion: [CheckedContinuation<Void, Never>] = []
	private var boundEndpoint: ProxyEndpoint?
	private var endpointFailure: ProxyError?
	private var nextWaiter: UInt64 = 0
	private var endpointWaiters: [UInt64: AsyncStream<Void>.Continuation] = [:]
	var endpointWaiterCount: Int { endpointWaiters.count }

	/// `handshakeTimeout` bounds the client's authentication and request; `dialTimeout`
	/// then bounds the node's resolution and TCP establishment. A first dial to a peer
	/// that has not yet learned this node can wait for WireGuard's 5 s handshake retry.
	public init(
		protocol protocolKind: ProxyProtocol,
		maximumConnections: Int = 64,
		handshakeTimeout: Duration = .seconds(5),
		dialTimeout: Duration = .seconds(30)
	) {
		precondition(
			maximumConnections > 0 && maximumConnections <= Int(Int32.max) && handshakeTimeout > .zero
				&& dialTimeout > .zero
		)
		self.protocolKind = protocolKind
		self.maximumConnections = maximumConnections
		self.handshakeTimeout = handshakeTimeout
		self.dialTimeout = dialTimeout
		credentials = ProxyCredentials()
		connections = ProxyConnections(maximum: maximumConnections)
	}

	/// Wait for the bound endpoint without depending on Service Lifecycle.
	/// Cancellation removes only this waiter. Startup failures wake every waiter.
	/// Listener readiness does not imply node authorization or address readiness.
	public var endpoint: ProxyEndpoint {
		get async throws(ProxyError) {
			while true {
				if Task.isCancelled { throw .transport(CancellationError()) }
				guard !stopped else { throw endpointFailure ?? .stopped }
				if let boundEndpoint { return boundEndpoint }
				await endpointChanged()
			}
		}
	}

	private func endpointChanged() async {
		let id = nextWaiter
		nextWaiter += 1
		let (changes, continuation) = AsyncStream<Void>.makeStream(bufferingPolicy: .bufferingNewest(1))
		endpointWaiters[id] = continuation
		var iterator = changes.makeAsyncIterator()
		_ = await iterator.next()
		endpointWaiters.removeValue(forKey: id)?.finish()
	}

	private func wakeEndpointWaiters() {
		for waiter in endpointWaiters.values { waiter.finish() }
	}

	/// Runs on NIO's shared `MultiThreadedEventLoopGroup.singleton`, which the node's
	/// own sockets also use, so the caller owns no event loops. The shared group is
	/// never shut down; stopping the proxy leaves it running. An application that
	/// disables NIO's singletons must pass its own group instead.
	public func run(
		node: TailscaleNode,
		ipv6: Bool = false,
		port: UInt16 = 0,
		logger: Logger = .current,
		onListening: @Sendable (SocketAddress) async -> Void = { _ in }
	) async throws(ProxyError) {
		try await run(
			node: node,
			on: MultiThreadedEventLoopGroup.singleton,
			ipv6: ipv6,
			port: port,
			logger: logger,
			onListening: onListening
		)
	}

	/// IPv4 or IPv6 loopback only; port zero selects an ephemeral port. The
	/// readiness callback supplies the actual endpoint after the listener binds.
	/// The group must be NIOPosix-compatible, and it outlives the proxy.
	/// Returns normally after ``shutdown()`` or cancellation, once accepted
	/// connections are joined; it throws only for a failure.
	public func run(
		node: TailscaleNode,
		on eventLoopGroup: any EventLoopGroup,
		ipv6: Bool = false,
		port: UInt16 = 0,
		logger: Logger = .current,
		onListening: @Sendable (SocketAddress) async -> Void = { _ in }
	) async throws(ProxyError) {
		try await run(
			node: node,
			on: eventLoopGroup,
			clock: ContinuousClock(),
			ipv6: ipv6,
			port: port,
			logger: logger,
			onListening: onListening
		)
	}

	@_spi(AdapterSupport) public func run(
		node: TailscaleNode,
		on eventLoopGroup: any EventLoopGroup,
		clock: some Clock<Duration>,
		ipv6: Bool = false,
		port: UInt16 = 0,
		logger: Logger = .current,
		onListening: @Sendable (SocketAddress) async -> Void = { _ in }
	) async throws(ProxyError) {
		guard !started else { throw .alreadyStarted }
		guard !stopped else { throw .stopped }
		started = true
		running = true
		defer {
			running = false
			stopped = true
			listener = nil
			boundEndpoint = nil
			wakeEndpointWaiters()
			let waiters = completion
			completion.removeAll()
			for waiter in waiters { waiter.resume() }
		}
		let credentials = credentials
		let protocolKind = protocolKind
		let connections = connections
		let handshakeTimeout = handshakeTimeout
		let dialTimeout = dialTimeout
		do {
			let server = try await ServerBootstrap(group: eventLoopGroup)
				// Permit a fresh owner to rebind after accepted sockets enter TIME_WAIT.
				.serverChannelOption(ChannelOptions.socketOption(.so_reuseaddr), value: 1)
				.serverChannelOption(ChannelOptions.backlog, value: Int32(maximumConnections))
				.serverChannelOption(ChannelOptions.maxMessagesPerRead, value: 1)
				.childChannelOption(ChannelOptions.allowRemoteHalfClosure, value: true)
				.childChannelOption(
					ChannelOptions.recvAllocator,
					value: FixedSizeRecvByteBufferAllocator(capacity: 16_384)
				)
				.childChannelOption(ChannelOptions.maxMessagesPerRead, value: 1)
				.childChannelOption(ChannelOptions.writeBufferWaterMark, value: .init(low: 16_384, high: 32_768))
				.bind(
					to: SocketAddress(ipAddress: ipv6 ? "::1" : "127.0.0.1", port: Int(port)),
					serverBackPressureStrategy: .init(lowWatermark: 1, highWatermark: 1)
				) { channel -> EventLoopFuture<ProxyConnection?> in
					channel.eventLoop.makeCompletedFuture {
						guard connections.insert(channel) else { return nil }
						switch protocolKind {
						case .socks5:
							try channel.pipeline.syncOperations.addHandler(
								ByteToMessageHandler(SOCKSDecoder(credentials: credentials), maximumBufferSize: 513)
							)
						case .httpConnect: try HTTPConnectHandler.install(on: channel, credentials: credentials)
						}
						return try ProxyConnection(
							connection: NIOAsyncChannel(
								wrappingChannelSynchronously: channel,
								configuration: .init(backPressureStrategy: .init(lowWatermark: 1, highWatermark: 2))
							),
							protocolKind: protocolKind,
							handshakeTimeout: handshakeTimeout,
							dialTimeout: dialTimeout
						)
					}
				}
			listener = server.channel
			guard let address = server.channel.localAddress,
				let endpoint = ProxyEndpoint(proxy: self, at: address)
			else {
				try await server.channel.close().get()
				throw ProxyError.rejected
			}
			boundEndpoint = endpoint
			wakeEndpointWaiters()
			if stopped { server.channel.close(promise: nil) }
			try await withTaskCancellationHandler {
				try await server.executeThenClose { inbound in
					if !stopped, let address = server.channel.localAddress { await onListening(address) }
					try await withThrowingTaskGroup(of: Void.self) { workers in
						defer { workers.cancelAll(); _ = connections.stop() }
						var count = 0
						for try await accepted in inbound {
							guard let accepted else { continue }
							if count == maximumConnections { try await workers.next(); count -= 1 }
							count += 1
							workers.addTask {
								do {
									try await accepted.run(node: node, clock: clock)
								} catch {
									if !Task.isCancelled {
										logger.debug("Proxy connection ended", metadata: ["error": "\(error)"])
									}
								}
							}
						}
					}
				}
			} onCancel: {
				server.channel.close(promise: nil)
				_ = connections.stop()
			}
		} catch {
			// NIO can report a cancelled run as a `CancellationError` before the
			// listener's close finishes the iterator; that run ends normally.
			let cancelled = error is CancellationError && Task.isCancelled
			if !cancelled { endpointFailure = .transport(error) }
			for channel in connections.stop() {
				do {
					try await channel.closeFuture.get()
				} catch {
					logger.info("Proxy cleanup failed", metadata: ["error": "\(error)"])
				}
			}
			if cancelled { return }
			throw .transport(error)
		}
		for channel in connections.stop() {
			do {
				try await channel.closeFuture.get()
			} catch {
				endpointFailure = .transport(error)
				throw .transport(error)
			}
		}
	}

	public func shutdown() async {
		stopped = true
		wakeEndpointWaiters()
		listener?.close(promise: nil)
		_ = connections.stop()
		if running { await withCheckedContinuation { completion.append($0) } }
	}
}
