// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Swift composes the existing native dataplane services instead of wgengine/magicsock.

import AsyncAlgorithms
import BART
import Control
package import ControlNative
import Dataplane
package import DataplaneNative
import Disco
import Keys
import Metrics
import Netstack
import NIOCore
package import NIOSSL
import PacketFilter
import PlatformFoundation
import Synchronization
import Tailscale
import Transport
package import TransportNative
import TunnelIO

/// Runs a network monitor, reporting each changed host network state.
package typealias NetworkMonitorRun =
	@Sendable (_ onUpdate: @escaping @Sendable (NetworkState) async -> Void) async throws -> Void

/// Test and interop seams for the runtime; applications use the defaults.
package struct RuntimeOptions: Sendable {
	/// Roots for DERP TLS. Native relays verify certificates even for nodes
	/// marked `InsecureForTests`; local relays supply a private root here.
	package var trustRoots: NIOSSLTrustRoots = .default
	/// Replaces the native DERP connection, for in-process relays.
	package var connectRelay: MultiDERP<ContinuousClock>.Connect?
	/// Whether to bind a UDP socket for direct paths. Without it every packet
	/// stays on DERP, like Go's `TS_DEBUG_ALWAYS_USE_DERP`.
	package var directPaths = true
	/// While closed, the direct UDP sockets drop every datagram in both
	/// directions, so a running transfer moves to DERP and back when reopened.
	package var directPathGate: DirectPathGate?
	/// How long a client's meow handshake retries; Go uses ten seconds.
	package var rendezvousTimeout = Rendezvous.timeout
	/// TIME-WAIT length of the Tailcat netstack: Go Tailcat's 5 s (1c61fc2).
	/// Go's TIME-WAIT test restores gVisor's 60 s default the same way.
	package var tcpTimeWaitSeconds: UInt16 = 5
	/// Replaces the host network monitor, to simulate one that cannot run.
	package var networkMonitor: NetworkMonitorRun?
	/// Proxies for relay connections, region probes and the DERP map: Go
	/// Tailcat's `feature/useproxy` reads `HTTPS_PROXY` (with `NO_PROXY`) and
	/// `ALL_PROXY` from the environment.
	package var proxies = ProxyConfiguration.processEnvironment
	/// Go Tailcat's `feature/derpwebsocket`: a refused DERP upgrade is retried
	/// as a WebSocket, which TLS-intercepting proxies often allow.
	package var derpWebSocketFallback = true

	package init() {}
}

/// Interrupts direct UDP without closing the sockets, as a network outage would.
package final class DirectPathGate: Sendable {
	private let closed = Atomic(false)

	package init() {}

	package var isOpen: Bool { !closed.load(ordering: .relaxed) }

	package func set(open: Bool) {
		closed.store(!open, ordering: .relaxed)
	}
}

/// How long a client retries the meow handshake, and how often it resends.
/// Go's Client.ping uses a 10-second limit and a one-second ticker.
enum Rendezvous {
	static let timeout = Duration.seconds(10)
	static let resendInterval = Duration.seconds(1)
}

/// One Tailcat node: a WireGuard identity on a fixed DERP region, with peers
/// configured by the meow handshake instead of a control plane. The server
/// learns each client from its meow ping; a client's only peer is the server
/// named by its address.
actor TailcatRuntime {
	enum Role: Sendable {
		case server(allowClient: (@Sendable (NodePublicKey) async -> Bool)?)
		case client(server: NodePublicKey, disco: DiscoPublicKey)
	}

	struct Client: Sendable {
		let node: Control::Node
	}

	let role: Role
	let nodeKey: NodePublicKey
	let discoKey: DiscoPublicKey
	let tunnelAddress: BART::IPAddress
	/// Where the relay region comes from: embedded regions, or a DERP map ID
	/// (-1 for the lowest-latency region), resolved when ``run()`` starts.
	let relay: (regions: [RelayRegion], regionID: Int64, derpMapURL: String)
	/// The resolved relay region, set before the services start.
	private(set) var region: RelayRegion?
	let presharedKey: PresharedKey
	/// Go's `locoBackend.hybrid`: the hybrid post-quantum handshake for the peer.
	private let hybrid: Bool
	/// This node's current direct endpoints, advertised to peers in CallMeMaybe.
	private var endpoints: [Disco::Endpoint] = []
	let peers: PeerRuntime<ContinuousClock, DiscoAddress>
	let stack: UserspaceStack
	let relays: MultiDERP<ContinuousClock>
	let stun: STUNRuntime<ContinuousClock>
	private let clock: ContinuousClock
	private let options: RuntimeOptions
	private let connector: NativeDERPConnector
	private let discoPair: DiscoKeyPair
	private let unixTime: @Sendable () -> Duration

	private var clients: [NodePublicKey: Client] = [:]
	private var nextClientID: Int64 = 2
	private var pendingAllow: Set<NodePublicKey> = []
	private let meows: AsyncStream<(NodePublicKey, DiscoPublicKey)>
	private let meowSink: AsyncStream<(NodePublicKey, DiscoPublicKey)>.Continuation

	/// Open forwarding scopes. While any is open, the server's packet
	/// filter admits that protocol to every destination, as Go's
	/// buildFilterLocked does when OnTCPForward or OnUDPForward is set.
	private var forwardingTCP = 0
	private var forwardingUDP = 0

	private var netmapRevision: UInt64 = 0
	private var appliedRevision: UInt64 = 0
	private var applyingNetmap = false
	private var netmapWaiters: [(revision: UInt64, resume: CheckedContinuation<Void, Never>)] = []

	private var meowed = false
	private var stopped = false
	private var phase = Phase.idle
	private var phaseWaiters: [UInt64: AsyncStream<Void>.Continuation] = [:]
	private var shutdownRequested = false
	private let shutdownSignal: AsyncStream<Void>
	private let requestShutdown: AsyncStream<Void>.Continuation

	enum Phase {
		case idle
		case running
		case stopped
	}
	private var nextWaiter: UInt64 = 0
	private var meowWaiters: [UInt64: AsyncStream<Void>.Continuation] = [:]

	init(
		role: Role,
		key: consuming NodeKeyPair,
		presharedKey: PresharedKey,
		hybrid: Bool = false,
		relay: (regions: [RelayRegion], regionID: Int64, derpMapURL: String),
		options: RuntimeOptions
	) {
		let clock = ContinuousClock()
		self.clock = clock
		self.role = role
		nodeKey = key.publicKey
		let disco = key.privateKey.tailcatDiscoKey()
		discoKey = disco.publicKey
		discoPair = DiscoKeyPair(privateKey: disco)
		tunnelAddress = key.publicKey.tailcatAddress
		self.relay = relay
		self.presharedKey = presharedKey
		self.hybrid = hybrid
		self.options = options
		// A client routes all of IPv6 to its server, whose AllowedIPs include
		// ::/0 as Go configures them; the server's stack accepts forwarded
		// destinations, which its packet filter admits only while forwarding.
		var isClient = false
		if case .client = role { isClient = true }
		stack = UserspaceStack(
			configuration: Self.stackConfiguration(isClient: isClient, timeWaitSeconds: options.tcpTimeWaitSeconds)
		)
		peers = PeerRuntime(
			key: key.privateKey.clone(),
			clock: clock,
			overlay: .init(1),
			relayEndpoint: { .relay($0) },
			routePolicy: PeerRoutePolicy(acceptsSubnetRoutes: isClient, acceptsDefaultRoute: isClient),
			presharedKey: presharedKey.bytes,
			hybridHandshakes: hybrid ? .always : .never
		)
		// Underlay transport 1 is direct UDP; relay regions take IDs from 2.
		// Relay instruments use the application's bootstrapped swift-metrics backend.
		// The STUN runtime's control lifecycle never connects, so it records nothing.
		relays = MultiDERP(clock: clock, firstTransportID: 2, metrics: MetricsSystem.factory)
		stun = STUNRuntime(clock: clock, control: ControlLifecycle(request: MapRequest()), transport: .init(1))
		connector = NativeDERPConnector(
			key: key,
			trustRoots: options.trustRoots,
			proxies: options.proxies.isEmpty ? nil : options.proxies,
			webSocketFallback: options.derpWebSocketFallback
		)
		(meows, meowSink) = AsyncStream.makeStream(bufferingPolicy: .bufferingNewest(64))
		(shutdownSignal, requestShutdown) = AsyncStream.makeStream()
		// Wall-clock time, as Go's tai64n.Now: WireGuard peers reject an
		// initiation whose timestamp is not newer than the last they saw, so a
		// restarted client must not restart its time.
		let epoch = Duration.seconds(Date().timeIntervalSince1970)
		let start = clock.now
		unixTime = { epoch + start.duration(to: clock.now) }
	}

	var regionID: Int { Int(region?.regionID ?? 0) }

	/// The home relay transport. Region IDs come from addresses and identity files;
	/// one outside DERP's region range has no transport rather than trapping.
	private var homeTransport: UnderlayTransportID? {
		get async {
			guard let id = UInt32(exactly: regionID) else { return nil }
			return await relays.transports[id]
		}
	}

	/// The server's address, once its region is resolved: Go's TailcatAddr,
	/// which always embeds the full region.
	var address: String? {
		region.map { region in
			ConnectionInfo(
				serverPublicKey: nodeKey,
				serverDiscoPublicKey: discoKey,
				presharedKey: presharedKey,
				hybrid: hybrid,
				regions: [region]
			).address.text
		}
	}

	// MARK: - Netmap

	/// Go builds the same nodes in locoBackend.Start and setNetworkMapLocked:
	/// the server is node 1 and clients are 2, 3, ... with single-address routes.
	private func snapshot() throws(NodeError) -> NetmapSnapshot {
		var peers: [Int64: Control::Node] = [:]
		let me = try Self.prefix(tunnelAddress)
		let everything = IPPrefix(.v6(.init(repeating: 0)), length: 0)
		var local = Control::Node()
		local.key = nodeKey
		local.discoKey = discoKey
		local.addresses = [me]
		local.homeDerp = regionID
		var rules: Ruleset = []
		switch role {
		case .server:
			local.id = 1
			local.stableId = "1"
			local.name = "server.tailcat."
			// Go's SelfNode AllowedIPs: forwarded destinations reach the stack, and
			// the packet filter below decides which are admitted.
			local.allowedIps = try [me, Self.prefix(text: "::/0")]
			for client in clients.values {
				peers[client.node.id] = client.node
			}
			// Go's buildFilterLocked with no served-port restriction: any tunnel
			// source may open TCP connections and UDP flows to the server's own
			// address; listeners remain the per-port gate.
			rules.append(
				Rule(
					src: SrcMatch(pfxs: [everything]),
					protos: [.tcp, .udp],
					dst: [DstMatch(ports: PortRange(first: 0, last: 65535), ips: [me.prefix])]
				)
			)
			// An open forwarding scope admits its protocol to every destination.
			let forwarded: [IpProto] = (forwardingTCP > 0 ? [.tcp] : []) + (forwardingUDP > 0 ? [.udp] : [])
			if !forwarded.isEmpty {
				rules.append(
					Rule(
						src: SrcMatch(pfxs: [everything]),
						protos: forwarded,
						dst: [DstMatch(ports: PortRange(first: 0, last: 65535), ips: [everything])]
					)
				)
			}
		case .client(let server, let disco):
			local.id = 2
			local.stableId = "2"
			local.name = "client.tailcat."
			var peer = Control::Node()
			peer.id = 1
			peer.stableId = "1"
			peer.name = "server.tailcat."
			peer.key = server
			peer.discoKey = disco
			let serverPrefix = try Self.prefix(server.tailcatAddress)
			peer.addresses = [serverPrefix]
			// Go routes all of IPv6 to the server: exit-node destinations, with
			// IPv4 carried in the NAT64 prefix, go through it.
			peer.allowedIps = try [serverPrefix, Self.prefix(text: "::/0")]
			peer.homeDerp = regionID
			// Like Go, a client installs no grants: the dataplane admits the server's
			// TCP replies and replies to UDP flows the client sent (DP3, DP4), and
			// drops anything the server starts.
			peers[1] = peer
		}
		var filter = MapFilter()
		filter.insert("tailcat", rules: rules)
		return NetmapSnapshot(node: local, peers: peers, derpMap: region?.derpMap, packetFilter: filter)
	}

	static func prefix(_ address: BART::IPAddress) throws(NodeError) -> IPPrefixText {
		try prefix(text: "\(Tailscale::IPAddress(address))/128")
	}

	static func prefix(text: String) throws(NodeError) -> IPPrefixText {
		do {
			return try IPPrefixText(text)
		} catch {
			throw .invalidAddress
		}
	}

	/// Opens or closes a forwarding scope, republishing the packet filter when
	/// the protocol's first scope opens or its last closes.
	func forwarding(tcp: Bool, opened: Bool) async throws(NodeError) {
		let before = tcp ? forwardingTCP : forwardingUDP
		let after = before + (opened ? 1 : -1)
		if tcp { forwardingTCP = after } else { forwardingUDP = after }
		if (before == 0) != (after == 0) { try await publishNetmap() }
	}

	/// Applies the current peer set, returning once the peer runtime holds a
	/// netmap at least as new as this call's. Snapshots are applied one at a
	/// time so a slow older snapshot can never replace a newer one.
	private func publishNetmap() async throws(NodeError) {
		netmapRevision += 1
		let target = netmapRevision
		if applyingNetmap {
			await withCheckedContinuation { netmapWaiters.append((target, $0)) }
			return
		}
		applyingNetmap = true
		defer { applyingNetmap = false }
		while appliedRevision < netmapRevision {
			let revision = netmapRevision
			let current: NetmapSnapshot
			do {
				current = try snapshot()
			} catch {
				resumeNetmapWaiters(upTo: .max)
				throw error
			}
			await peers.apply(current)
			appliedRevision = revision
			resumeNetmapWaiters(upTo: revision)
		}
	}

	private func resumeNetmapWaiters(upTo revision: UInt64) {
		let ready = netmapWaiters.filter { $0.revision <= revision }
		netmapWaiters.removeAll { $0.revision <= revision }
		for waiter in ready { waiter.resume.resume() }
	}

	// MARK: - Services

	/// Resolves the relay region, then runs every service as a joined child
	/// until ``shutdown()``, cancellation or the first failure. Returns normally
	/// only after a requested shutdown.
	func run() async throws(TailcatError) {
		guard phase == .idle else { throw .node(.alreadyStarted) }
		phase = .running
		defer {
			phase = .stopped
			stopped = true
			wakePhaseWaiters()
		}
		do throws(TailcatError) {
			try await runPhases()
		} catch {
			// Recorded before waiters wake, so `Server.address` and `Client.ping()`
			// report why the endpoint stopped instead of only that it did.
			failure = error
			throw error
		}
	}

	private func runPhases() async throws(TailcatError) {
		guard !shutdownRequested else { return }
		let mode: DERPMapFetcher.Mode
		if case .server = role {
			mode = .server
		} else {
			mode = .client
		}
		let resolved = try await RelayRegion.resolve(
			embedded: relay.regions,
			regionID: relay.regionID,
			derpMapURL: relay.derpMapURL,
			mode: mode,
			trustRoots: options.trustRoots,
			proxies: options.proxies.isEmpty ? nil : options.proxies
		)
		region = resolved
		guard !shutdownRequested else { return }
		do throws(NodeError) {
			try await runServices(region: resolved)
		} catch {
			throw .node(error)
		}
	}

	/// The failure that ended ``run()``, if it failed.
	private(set) var failure: TailcatError?

	/// The failure to report to an operation that found the endpoint stopped:
	/// `run()`'s own failure when there is one.
	func stoppedFailure(_ error: NodeError) -> TailcatError {
		if error == .stopped, let failure { return failure }
		return .node(error)
	}

	private func runServices(region: RelayRegion) async throws(NodeError) {
		do {
			try await peers.configureDisco(key: discoPair.clone())
		} catch {
			throw .service(error, in: .discovery)
		}
		try await publishNetmap()
		await relays.update(map: region.derpMap)
		await relays.selectHome(regionID)
		await peers.updateDERPTransports(relays.transports)
		if options.directPaths {
			await stun.update(map: region.derpMap)
		}
		let direct: TailcatDirectTransport?
		if options.directPaths {
			// IPv4 is required; IPv6 is optional, as Go's magicsock and the node treat it.
			let socket4: UDPDriver.Socket
			do {
				socket4 = try await UDPDriver.bind(host: "0.0.0.0", port: 0)
			} catch {
				throw .service(error, in: .direct)
			}
			let socket6: UDPDriver.Socket?
			do {
				socket6 = try await UDPDriver.bind(host: "::", port: 0)
			} catch {
				socket6 = nil
			}
			sockets = [socket4, socket6].compactMap(\.self)
			direct = TailcatDirectTransport(
				socket4: socket4,
				socket6: socket6,
				clock: clock,
				peers: peers,
				stun: stun,
				gate: options.directPathGate,
				unixTime: unixTime
			)
		} else {
			direct = nil
		}
		let connect: MultiDERP<ContinuousClock>.Connect
		if let custom = options.connectRelay {
			connect = custom
		} else {
			let connector = connector
			connect = { work throws(MultiDERPError) in try await connector.connect(work) }
		}
		let io = TailcatPacketIO(peers: peers, stack: stack, relays: relays, direct: direct, unixTime: unixTime)
		let failure: NodeError? = await withTaskGroup(of: NodeError?.self) { group in
			defer { group.cancelAll() }
			group.addTask {
				// The stack accepts addresses only once its loop runs; sockets
				// wait for this before opening.
				let address = self.tunnelAddress
				do throws(NetstackError) {
					try await self.stack.setAddresses([address])
				} catch {
					return Task.isCancelled ? nil : .socket(error)
				}
				await self.markReady()
				return nil
			}
			group.addTask {
				for await _ in self.shutdownSignal {}
				return nil
			}
			group.addTask {
				await Self.service(.stack) { () async throws(NetstackError) in
					try await self.stack.run(clock: self.clock)
				}
			}
			group.addTask {
				await Self.service(.relay) { () async throws(MultiDERPError) in
					try await self.relays.run(
						connect: connect,
						onTransports: { await self.peers.updateDERPTransports($0) },
						onPacket: { transport, datagrams in
							await self.receiveRelay(datagrams, transport: transport, io: io)
						}
					)
				}
			}
			if let direct {
				group.addTask {
					await direct.run(
						receive: { result in
							// Per-packet failures are packet loss, as in the node runtime.
							try? await io.receive(result)
						},
						onEndpoints: { await self.endpointsChanged($0) }
					)
				}
				group.addTask {
					await Self.service(.networkMonitor) { () async throws(CancellationError) in
						let onUpdate: @Sendable (NetworkState) async -> Void = { await direct.networkChanged($0) }
						do {
							if let monitor = self.options.networkMonitor {
								try await monitor(onUpdate)
							} else {
								try await HostNetworkMonitor.run(clock: self.clock, onUpdate: onUpdate)
							}
						} catch {
							if Task.isCancelled { throw CancellationError() }
							// Go Tailcat 3f67a54: where the host's network state cannot be
							// monitored (a sandbox without netlink), continue without it.
							// The userspace stack works; it just misses network changes.
							while !Task.isCancelled { try? await Task.sleep(for: .seconds(3600)) }
						}
					}
				}
			}
			group.addTask {
				await Self.service(.discovery) { () async throws(PeerRuntimeError) in
					try await self.peers.runPathDiscovery(transport: .init(1), send: { try? await io.send($0) })
				}
			}
			group.addTask {
				await Self.service(.peers) { () async throws(PeerRuntimeError) in
					try await self.peers.run(unixTime: self.unixTime, send: { try? await io.send($0) })
				}
			}
			group.addTask {
				await Self.service(.forwarding) { () async throws(NodeError) in
					do {
						while let packets = try await self.stack.receive() {
							var result = try await self.peers.processOutbound(packets, unixTime: self.unixTime())
							try await io.deliver(exchange(&result.loopback, with: .init()))
							try? await io.send(result.toPeers)
						}
					} catch let error as NodeError {
						throw error
					} catch {
						throw .service(error, in: .forwarding)
					}
				}
			}
			group.addTask {
				// Reset TCP congestion state when a peer moves between relay and direct.
				await self.peers.observePathChanges { changes in
					let direct = changes.filter(\.value).map(\.key)
					let relayed = changes.filter { !$0.value }.map(\.key)
					if !direct.isEmpty { await self.stack.pathChanged(direct: true, toward: direct) }
					if !relayed.isEmpty { await self.stack.pathChanged(direct: false, toward: relayed) }
				}
				return nil
			}
			if case .server(let allowClient) = role {
				group.addTask {
					await self.admitClients(allowClient: allowClient)
					return nil
				}
			}
			while let result = await group.next() {
				if let result { return result }
				if Task.isCancelled || shutdownRequested { return nil }
			}
			return nil
		}
		stopped = true
		meowSink.finish()
		for waiter in meowWaiters.values { waiter.finish() }
		for socket in sockets {
			do {
				try await socket.channel.close()
			} catch {
				// The recovering socket owner may already have closed it.
			}
		}
		sockets = []
		if shutdownRequested { return }
		if let failure, failure != .cancelled, !Task.isCancelled { throw failure }
		throw .cancelled
	}

	private var ready = false
	private var sockets: [UDPDriver.Socket] = []

	private func markReady() {
		ready = true
		wakePhaseWaiters()
	}

	/// Callers suspended in ``waitUntilRunning()``, for tests.
	var phaseWaiterCount: Int { phaseWaiters.count }

	/// Readiness, shutdown and the end of ``run()`` each change what
	/// ``waitUntilRunning()`` reports, so each wakes its waiters to check again.
	private func wakePhaseWaiters() {
		for waiter in phaseWaiters.values { waiter.finish() }
		phaseWaiters.removeAll()
	}

	/// Ends ``run()`` normally, joining every service. Callers waiting for
	/// startup, including before ``run()``, report `stopped`.
	func shutdown() {
		shutdownRequested = true
		requestShutdown.finish()
		wakePhaseWaiters()
	}

	/// Waits until the services are running, for operations started before
	/// or alongside ``run()``.
	func waitUntilRunning() async throws(NodeError) {
		// A cancelled waiter's stream ends, and it removes only its own entry.
		while true {
			if phase == .stopped || shutdownRequested { throw .stopped }
			if ready, phase == .running { return }
			if Task.isCancelled { throw .cancelled }
			let id = nextWaiter
			nextWaiter += 1
			let (stream, waiter) = AsyncStream<Void>.makeStream()
			phaseWaiters[id] = waiter
			for await _ in stream {}
			phaseWaiters.removeValue(forKey: id)
		}
	}

	/// A service's failure, or `serviceEnded` if it returned while running.
	private static func service<E: Error>(
		_ component: NodeComponent,
		_ operation: () async throws(E) -> Void
	) async -> NodeError? {
		do {
			try await operation()
			return Task.isCancelled ? nil : .serviceEnded(component)
		} catch {
			if Task.isCancelled { return nil }
			return .service(error, in: component)
		}
	}

	// MARK: - Meow handshake

	/// Meow packets are raw DERP payloads, intercepted before the dataplane as
	/// Go's OnDERPRecv hook does; everything else is ordinary tunnel traffic.
	private func receiveRelay(
		_ datagrams: [DERPDatagram],
		transport: UnderlayTransportID,
		io: TailcatPacketIO<ContinuousClock>
	) async {
		// Meow packets are rare; a batch without one goes through uncopied.
		guard datagrams.contains(where: { MeowPacket.hasMagic($0.payload.readableBytesUInt8Span) }) else {
			await deliverRelay(datagrams, transport: transport, io: io)
			return
		}
		var tunnel: [DERPDatagram] = []
		tunnel.reserveCapacity(datagrams.count)
		for datagram in datagrams {
			let payload = datagram.payload
			guard MeowPacket.hasMagic(payload.readableBytesUInt8Span) else {
				tunnel.append(datagram)
				continue
			}
			switch (role, MeowPacket(payload.readableBytesUInt8Span)) {
			case (.server, .ping(_, let disco)):
				// The DERP source key, not the key inside the ping, identifies the
				// client, as in Go's onDERPRecv.
				meowSink.yield((datagram.peer, disco))
			case (.client(let server, _), .pong) where datagram.peer == server:
				if markMeowed() {
					// The server now knows this client: tell it our endpoints so
					// both sides can try a direct path, as Go's onMeowed does.
					await advertiseEndpoints(to: [server])
				}
			default:
				// Servers ignore pongs and clients ignore pings, as in Go.
				break
			}
		}
		guard !tunnel.isEmpty else { return }
		await deliverRelay(tunnel, transport: transport, io: io)
	}

	private func deliverRelay(
		_ datagrams: [DERPDatagram],
		transport: UnderlayTransportID,
		io: TailcatPacketIO<ContinuousClock>
	) async {
		do {
			try await io.receiveRelay(datagrams, transport: transport)
		} catch {
			// Malformed or unauthenticated packets are dropped, as on the node.
		}
	}

	/// Go's onMeow: admits a client once, asking the hook without holding any
	/// lock and at most once per key at a time, then acknowledges it. A
	/// rejected client gets no reply and is asked about again when it retries.
	private func admitClients(allowClient: (@Sendable (NodePublicKey) async -> Bool)?) async {
		await withTaskGroup(of: Void.self) { group in
			for await (key, disco) in meows {
				if clients[key] != nil {
					await acknowledge(key)
					continue
				}
				guard let allowClient else {
					await admit(key, disco: disco)
					continue
				}
				guard pendingAllow.insert(key).inserted else { continue }
				group.addTask {
					let allowed = await allowClient(key)
					await self.finishAllow(key, disco: disco, allowed: allowed)
				}
			}
			group.cancelAll()
		}
	}

	private func finishAllow(
		_ key: NodePublicKey,
		disco: DiscoPublicKey,
		allowed: Bool
	) async {
		pendingAllow.remove(key)
		guard allowed, !Task.isCancelled else { return }
		await admit(key, disco: disco)
	}

	private func admit(
		_ key: NodePublicKey,
		disco: DiscoPublicKey
	) async {
		if clients[key] == nil {
			// IDs are never reused: after a removal a recount could collide.
			let id = nextClientID
			nextClientID += 1
			var node = Control::Node()
			node.id = id
			node.stableId = String(id)
			node.name = "client\(id).tailcat."
			node.key = key
			node.discoKey = disco
			do {
				let prefix = try Self.prefix(key.tailcatAddress)
				node.addresses = [prefix]
				node.allowedIps = [prefix]
			} catch {
				return
			}
			node.homeDerp = regionID
			clients[key] = Client(node: node)
			do {
				try await publishNetmap()
			} catch {
				return
			}
		}
		await acknowledge(key)
		// Tell the client our endpoints so both sides can try a direct path.
		await advertiseEndpoints(to: [key])
	}

	/// "Meowed" tells the client it can start dialing; send it only after the
	/// client is a configured peer.
	private func acknowledge(_ key: NodePublicKey) async {
		guard clients[key] != nil, let transport = await homeTransport else { return }
		do {
			try await relays.send(
				DERPDatagram(peer: key, payload: ByteBuffer(bytes: MeowPacket.pong.bytes)),
				via: transport
			)
		} catch {
			// DERP delivery is best effort; the client resends its ping.
		}
	}

	/// Go's Server.DisconnectClient: forgets the client and stops routing its
	/// traffic. Its connections stall rather than reset.
	func disconnect(_ key: NodePublicKey) async -> Bool {
		guard clients.removeValue(forKey: key) != nil else { return false }
		do {
			try await publishNetmap()
		} catch {
			// The address of a key always forms a valid prefix.
		}
		return true
	}

	/// The client key whose tunnel address is `address`, as Go's Server.PeerKey.
	func peerKey(for address: BART::IPAddress) -> NodePublicKey? {
		switch role {
		case .server:
			clients.keys.first { $0.tailcatAddress == address }
		case .client(let server, _):
			server
		}
	}

	var clientKeys: [NodePublicKey] { Array(clients.keys) }

	/// Whether packets to the peer with `key` currently take a direct UDP path.
	func usesDirectPath(to key: NodePublicKey) async -> Bool {
		guard let peer = await peers.peerID(.nodeKey(key)) else { return false }
		return await peers.underlayRoute(peer)?.transport == UnderlayTransportID(1)
	}

	/// Records the first acknowledgment; returns whether this was it.
	private func markMeowed() -> Bool {
		guard !meowed else { return false }
		meowed = true
		for waiter in meowWaiters.values { waiter.finish() }
		meowWaiters.removeAll()
		return true
	}

	// MARK: - Endpoint advertisement

	/// Go's onEngineStatus: when this node's direct endpoints change, advertise
	/// them to every peer. Without a control plane, CallMeMaybe over DERP is how
	/// a peer learns where to send direct-path pings.
	private func endpointsChanged(_ published: [Control::Endpoint]) async {
		let current = Array(
			Set(published.map { Disco::Endpoint(address: $0.address.ip.address, port: $0.address.port) })
		).sorted()
		guard current != endpoints else { return }
		endpoints = current
		guard !current.isEmpty else { return }
		await advertiseEndpoints(to: peerKeys)
	}

	private var peerKeys: [NodePublicKey] {
		switch role {
		case .server:
			Array(clients.keys)
		case .client(let server, _):
			[server]
		}
	}

	/// Go's advertiseEndpoints: a disco CallMeMaybe with our endpoints, sealed
	/// to each peer's disco key and sent through DERP. Idempotent.
	private func advertiseEndpoints(to keys: [NodePublicKey]) async {
		let endpoints = endpoints
		guard !endpoints.isEmpty, let transport = await homeTransport else { return }
		for key in keys {
			guard let peer = await peers.peerID(.nodeKey(key)) else { continue }
			do {
				let packet = try await peers.makeCallMeMaybe(to: peer, endpoints: endpoints)
				try await relays.send(
					DERPDatagram(peer: key, payload: TailcatPacketIO<ContinuousClock>.byteBuffer(packet)),
					via: transport
				)
			} catch {
				// DERP delivery is best effort; the next change or admission resends.
			}
		}
	}

	/// Go's `Client.ping`: sends a meow through DERP, resending every second
	/// because the relay drops packets for a key that is not connected yet,
	/// until the server acknowledges or ten seconds pass, and returns that
	/// round's latency. Once acknowledged, socket operations skip it
	/// (`always: false`, Go's `up`), while an explicit ping (`always: true`)
	/// still sends one meow, which makes a restarted server add this client again.
	func rendezvous(always: Bool = false) async throws(NodeError) -> Duration {
		guard case .client(let server, _) = role else { return .zero }
		if meowed, !always { return .zero }
		let start = clock.now
		let deadline = start.advanced(by: options.rendezvousTimeout)
		let ping = ByteBuffer(bytes: MeowPacket.ping(node: nodeKey, disco: discoKey).bytes)
		while true {
			guard !stopped else { throw .stopped }
			if let transport = await homeTransport {
				do {
					try await relays.send(DERPDatagram(peer: server, payload: ping), via: transport)
				} catch {
					// Early relay losses are retried by the next resend.
				}
			}
			if meowed { return start.duration(to: clock.now) }
			// A fresh stream per wait: cancelling an AsyncStream's pending
			// iteration terminates that stream.
			let id = nextWaiter
			nextWaiter += 1
			let (acknowledged, waiter) = AsyncStream<Void>.makeStream()
			meowWaiters[id] = waiter
			let next = min(clock.now.advanced(by: Rendezvous.resendInterval), deadline)
			let clock = clock
			await withTaskGroup(of: Void.self) { group in
				group.addTask {
					for await _ in acknowledged {}
				}
				group.addTask {
					do {
						try await clock.sleep(until: next, tolerance: .zero)
					} catch {
						// Cancellation ends the wait; the caller observes it below.
					}
				}
				await group.next()
				group.cancelAll()
			}
			meowWaiters.removeValue(forKey: id)?.finish()
			if meowed { return start.duration(to: clock.now) }
			if Task.isCancelled { throw .cancelled }
			if clock.now >= deadline { throw .timedOut }
		}
	}
}

extension TailcatRuntime {
	/// The node's netstack settings, plus forwarding on a server and the
	/// TIME-WAIT length (5 s by default, Go Tailcat 1c61fc2): a SYN reusing a
	/// 4-tuple still in TIME-WAIT is dropped, so a client redialing from the
	/// same port waits until it expires, in gVisor and in this stack alike.
	static func stackConfiguration(isClient: Bool, timeWaitSeconds: UInt16) -> NetstackConfiguration {
		var configuration = NetstackConfiguration.nodeRuntime
		configuration.forwarding = !isClient
		configuration.tcpTimeWaitSeconds = timeWaitSeconds
		return configuration
	}
}
