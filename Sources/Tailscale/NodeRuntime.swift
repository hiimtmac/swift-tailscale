// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import AsyncAlgorithms
import BART
import Control
import ControlNative
import Dataplane
import DataplaneNative
import Keys
import Logging
import Metrics
import Netstack
import NIOCore
import NIOSSL
import PlatformFoundation
import TailnetLock
import Transport
import TransportNative
import TunnelIO

extension TailscaleNode {
	func runNative<C: Clock<Duration>>(
		clock: C,
		trustRoots: NIOSSLTrustRoots = .default,
		controlAddress: SocketAddress? = nil
	) async throws(NodeError) {
		try await runReplacingRuntimes { identity, expiredKey in
			NodeRuntime(
				configuration: configuration,
				identity: identity,
				authKey: authKey,
				expiredKey: expiredKey,
				clock: clock,
				trustRoots: trustRoots,
				controlAddress: controlAddress,
				servicesHash: serviceHosting.services.servicesHash
			)
		}
	}

	/// Runs one runtime after another: a node-key expiry or a logout ends the
	/// current one and starts the next with a new identity.
	func runReplacingRuntimes<Runtime: RunnableNodeServices>(
		_ makeRuntime: (consuming NodeIdentity, _ expiredKey: ExpiredNodeKey?) -> Runtime
	) async throws(NodeError) {
		var expiredKey: ExpiredNodeKey?
		while true {
			let runtime = try makeRuntime(copyIdentity(), expiredKey)
			services = runtime
			endRestart()
			do {
				try await runtime.run(node: self)
			} catch {
				await finishLogoutCalls()
				await retire(runtime)
				throw error
			}
			// Control may already have accepted a logout. Its new identity is saved
			// even when the node is stopping, or the next run would load an expired key.
			await finishLogoutCalls()
			await retire(runtime)
			if let outcome = logouts.outcome.take() {
				switch outcome {
				case .saving, .saved: break
				case .failed(.cancelled):
					do throws(NodeError) { try await replaceLogin() } catch {
						// Shutdown cancels this task too; `runScoped` then saves it.
						logouts.outcome = .failed(error)
						throw error
					}
				case .failed(let error): throw error
				}
				guard phase == .running, !Task.isCancelled else { return }
				expiredKey = nil
				continue
			}
			guard let reason = await runtime.restartReason, phase == .running, !Task.isCancelled else { return }
			// Regenerate, as Go does; a replacement rejected before it ever
			// registered ends the node (`NodeRuntime.mayRegenerate`).
			let expired = try copyIdentity()
			let replacement = expired.replacingNodeKey()
			try await persist(replacement)
			var signature: [UInt8]?
			if case .nodeKeyExpired(let returned) = reason { signature = returned }
			expiredKey = ExpiredNodeKey(publicKey: expired.nodeKey, signature: signature)
			identity = consume replacement
		}
	}

	/// A copy of the current identity. Swift 6.4.2 rejects `identity?.clone()` on
	/// this actor's noncopyable optional, so take the value and put a copy back.
	func copyIdentity() throws(NodeError) -> NodeIdentity {
		guard let current = identity.take() else { throw .stopped }
		identity = current.clone()
		return current
	}

	/// Saves a regenerated identity before it is used, so a crash cannot leave
	/// the registered key unsaved.
	func persist(_ rotated: borrowing NodeIdentity) async throws(NodeError) {
		if let path = rotated.keyFile {
			do { try await KeyFile.save(rotated.state, at: path) } catch {
				throw error == .cancelled ? .cancelled : .identityWrite
			}
		}
		await onIdentityChange?(rotated)
	}
}

/// Thrown by the control service when control reports an expired node key and
/// this runtime may regenerate it; ends the runtime without failing the node.
struct NodeKeyRegeneration: Error {}

/// Owns all native services within one joined task tree. Generic clock plumbing
/// stays internal; the application shares the non-generic TailscaleNode actor.
actor NodeRuntime<C: Clock<Duration>>: RunnableNodeServices {
	private let configuration: NodeConfiguration
	private let keys: Keys::NodeState
	private let authKey: String?
	private let clock: C
	private let trustRoots: NIOSSLTrustRoots
	private let controlAddress: SocketAddress?
	let peers: PeerRuntime<C, DiscoAddress>
	/// Matches ts_runtime's public netstack configuration (64 KiB TCP buffers),
	/// which overrides the smoltcp crate's 16 KiB default.
	let stack = UserspaceStack(configuration: .nodeRuntime)
	let control: ControlLifecycle
	private let home = DERPHomeSelection()
	private let relays: MultiDERP<C>
	private let stun: STUNRuntime<C>
	private let checks: NetworkCheckRuntime<C>
	private let unixTime: @Sendable () -> Duration
	/// Go's backend `keyExpired`, judged on each delivered map.
	private var selfKey = SelfKeyExpiry()
	private let expiredKey: ExpiredNodeKey?
	/// Where the tailnet's lock is stored, beside the key file.
	private let lockFile: String?
	/// What control returned with the latest expiry of this runtime's node key.
	private var returnedSignature: [UInt8]?
	/// Why this runtime ended early so its owner can start a replacement.
	private(set) var restartReason: NodeRestart?
	private let restartSignal: AsyncStream<Void>
	private let requestRestart: AsyncStream<Void>.Continuation
	private var io: NodePacketIO<C>?
	/// Control's UDP offload switches (U6), kept across socket generations.
	private let offload = UDPOffloadControl()
	private var hasIPv6 = false
	/// Control accepted this runtime's node key. A later expiry is a new one, so
	/// the key is regenerated again; only an immediate repeat is terminal.
	private var registered = false
	/// The newest Services hash for control (`advertiseServices(hash:)`).
	private let servicesHashes: AsyncStream<String>
	private let servicesHashUpdates: AsyncStream<String>.Continuation
	/// Asks for the node's current preferences to be sent (`publishPreferences()`).
	private let preferenceRequests: AsyncStream<Void>
	private let requestPreferences: AsyncStream<Void>.Continuation

	init(
		configuration: NodeConfiguration,
		identity: consuming NodeIdentity,
		authKey: String?,
		expiredKey: ExpiredNodeKey? = nil,
		clock: C,
		trustRoots: NIOSSLTrustRoots,
		controlAddress: SocketAddress?,
		servicesHash: String = ""
	) {
		self.configuration = configuration
		self.authKey = authKey
		self.expiredKey = expiredKey
		lockFile = identity.keyFile.map(NodeLock.path)
		self.clock = clock
		self.trustRoots = trustRoots
		self.controlAddress = controlAddress
		let keys = Keys::NodeState(persisted: identity.state)
		var request = ControlMapPolling.request(
			configuration: configuration.registration,
			nodeKey: keys.nodeKeys.publicKey,
			discoKey: keys.discoKeys.publicKey
		)
		// Go reports a selected exit node in Hostinfo from the first request.
		request.hostInfo?.exitNodeId = configuration.preferences.selectedExitNodeID ?? ""
		// Service listeners outlive a runtime restart's control session.
		request.hostInfo?.servicesHash = servicesHash
		// Instruments use the application's bootstrapped swift-metrics backend, read
		// once per run; without one, `MetricsSystem.factory` discards them.
		let control = ControlLifecycle(request: request, metrics: MetricsSystem.factory)
		self.control = control
		(servicesHashes, servicesHashUpdates) = AsyncStream.makeStream(bufferingPolicy: .bufferingNewest(1))
		(preferenceRequests, requestPreferences) = AsyncStream.makeStream(bufferingPolicy: .bufferingNewest(1))
		peers = PeerRuntime(
			key: keys.nodeKeys.privateKey.clone(),
			clock: clock,
			overlay: .init(1),
			relayEndpoint: { .relay($0) },
			routePolicy: configuration.preferences.routePolicy,
			hybridHandshakes: .advertising(.current),
			advertisesDiscoKeys: true
		)
		relays = MultiDERP(clock: clock, firstTransportID: 2, metrics: MetricsSystem.factory)
		stun = STUNRuntime(clock: clock, control: control, transport: .init(1))
		let proxies = configuration.proxyConfiguration
		let contexts = HTTPSProbeContexts(trustRoots: trustRoots)
		checks = NetworkCheckRuntime(
			clock: clock,
			control: control,
			relay: home,
			probe: { server, configuration in
				await HTTPSProbe.measure(
					server: server,
					configuration: configuration,
					clock: clock,
					contexts: contexts,
					proxies: proxies
				)
			}
		)
		self.keys = consume keys
		(restartSignal, requestRestart) = AsyncStream<Void>.makeStream()
		let epoch = Duration.seconds(Date().timeIntervalSince1970)
		let start = clock.now
		unixTime = { epoch + start.duration(to: clock.now) }
	}

	func run(node: TailscaleNode) async throws(NodeError) {
		let socket4: UDPDriver.Socket
		do {
			try await peers.configureDisco(key: keys.discoKeys.clone())
			socket4 = try await UDPDriver.bind(host: "0.0.0.0", port: 0)
		} catch {
			throw .service(error, in: .direct)
		}
		// IPv4 is required; Rust tolerates a host without IPv6. Publish the
		// failed optional bind so applications can observe that limitation.
		let socket6: UDPDriver.Socket?
		do {
			socket6 = try await UDPDriver.bind(host: "::", port: 0)
		} catch {
			socket6 = nil
			await node.recordNetworkIssue(.service(error, in: .direct))
		}
		let direct = NodeDirectTransport(
			socket4: socket4,
			socket6: socket6,
			clock: clock,
			peers: peers,
			stun: stun,
			control: control,
			mapsPorts: configuration.mapsPorts,
			offload: offload,
			unixTime: unixTime
		)
		let io = NodePacketIO(peers: peers, stack: stack, relays: relays, direct: direct, unixTime: unixTime)
		self.io = io
		hasIPv6 = socket6 != nil
		defer { self.io = nil }
		// Go's node uses environment proxies for relays but never its WebSocket
		// fallback, which only Tailcat links (TC12).
		let connector = NativeDERPConnector(
			key: keys.nodeKeys.clone(),
			trustRoots: trustRoots,
			proxies: configuration.proxyConfiguration
		)
		await withTaskGroup(of: Void.self) { group in
			defer { group.cancelAll() }
			group.addTask {
				await node.runService(.stack) { try await self.stack.run(clock: self.clock) }
			}
			group.addTask {
				await node.runService(.direct) {
					try await direct.run(
						node: node,
						receive: { result throws(NodeError) in
							try await io.receive(result)
						}
					)
				}
			}
			group.addTask {
				await node.runService(.relay) {
					try await self.relays.run(
						home: self.home,
						connect: { work throws(MultiDERPError) in try await connector.connect(work) },
						onTransports: { await self.peers.updateDERPTransports($0) },
						onPacket: { transport, packets in
							await io.receiveRelay(packets, transport: transport) {
								await node.packetFailed($0, in: .forwarding)
							}
						},
						onFailure: { region, error in
							// Region retries and fresh-control recovery remain owned by
							// MultiDERP; report loss without terminating other regions.
							await node.recordNetworkIssue(.relayRegion(region, failure: .relay(error)))
						}
					)
				}
			}
			group.addTask {
				await node.runService(.networkCheck) {
					try await self.checks.run(onControlError: { error in
						// Control reconnects and replays the retained measurement.
						await node.recordNetworkIssue(.service(error, in: .control))
					})
				}
			}
			// tailscale-rs has no Android monitor (`ts_netmon::platform_mon()` is
			// None there) and its runtime starts none. Android denies apps the
			// rtnetlink group bind and link dump since API 30, so the node runs
			// without host network updates, as Rust does (see
			// HostNetworkMonitoring.md#android).
			#if !os(Android)
				group.addTask {
					await node.runService(.networkMonitor) {
						try await HostNetworkMonitor.run(clock: self.clock) { state in
							await direct.networkChanged(state)
							await self.checks.networkChanged(state)
							await self.relays.networkChanged(
								localAddresses: Set(state.addresses.values.flatMap { $0.map(\.address) })
							)
						}
					}
				}
			#endif
			group.addTask {
				await node.runService(.discovery) {
					try await self.peers.runPathDiscovery(
						transport: .init(1),
						send: {
							do throws(NodeError) {
								try await io.send($0)
							} catch {
								await node.packetFailed(error)
							}
						}
					)
				}
			}
			group.addTask {
				await node.runService(.peers) {
					try await self.peers.run(
						unixTime: self.unixTime,
						send: {
							do throws(NodeError) {
								try await io.send($0)
							} catch {
								await node.packetFailed(error)
							}
						}
					)
				}
			}
			group.addTask {
				await node.runService(.forwarding) {
					while let packets = try await self.stack.receive() {
						var result = try await self.peers.processOutbound(packets, unixTime: self.unixTime())
						try await io.deliver(exchange(&result.loopback, with: .init()))
						do throws(NodeError) { try await io.send(result.toPeers) } catch {
							await node.packetFailed(error)
						}
					}
				}
			}
			group.addTask {
				await node.runService(.control) {
					do {
						try await self.runControl(node: node)
					} catch NodeError.nodeKeyExpired {
						guard await self.mayRegenerate else { throw NodeError.nodeKeyExpired }
						await node.beginRestart()
						await self.restart(.nodeKeyExpired(signature: self.returnedSignature))
						throw NodeKeyRegeneration()
					}
				}
			}
			group.addTask {
				// Listener scopes only queue their hash, as Go's ListenService only
				// edits preferences; the newest one is sent from here.
				for await hash in self.servicesHashes {
					do throws(MapPollingError) {
						try await self.control.updateServicesHash(hash)
					} catch .cancelled {
						// The runtime is ending.
					} catch {
						// The session closed; its reconnect registers with this hash.
						await node.recordNetworkIssue(.service(error, in: .control))
					}
				}
			}
			group.addTask { await node.publishPreferences(on: self.preferenceRequests, to: self.control) }
			group.addTask {
				// A logout or node-key expiry ends this runtime; its owner replaces it.
				for await _ in self.restartSignal {}
			}
			group.addTask {
				// The node reports an exit node active only with this runtime's routes.
				await self.peers.observeExitRoute { await node.exitRouteChanged($0, from: self) }
				// The subscription ends only at shutdown; never end the node group early.
				let (forever, keepAlive) = AsyncStream<Void>.makeStream()
				for await _ in forever {}
				keepAlive.finish()
			}
			group.addTask {
				// Reset TCP congestion state and resize offered receive windows when a
				// peer moves between relay and direct.
				await self.peers.observePathChanges { changes in
					let direct = changes.filter(\.value).map(\.key)
					let relayed = changes.filter { !$0.value }.map(\.key)
					if !direct.isEmpty { await self.stack.pathChanged(direct: true, toward: direct) }
					if !relayed.isEmpty { await self.stack.pathChanged(direct: false, toward: relayed) }
				}
				// The subscription ends only at shutdown; never end the node group early.
				let (forever, keepAlive) = AsyncStream<Void>.makeStream()
				for await _ in forever {}
				keepAlive.finish()
			}
			_ = await group.next()
		}
		// NIO Channel.close() awaits its close future with get(), which joins
		// completion regardless of task cancellation. Shielding is redundant.
		var cleanup: [NodeError] = []
		for socket in [socket4, socket6].compactMap(\.self) {
			do {
				try await socket.channel.close()
			} catch ChannelError.alreadyClosed {
				// The recovery runner normally closes its channel before joining.
			} catch {
				cleanup.append(.service(error, in: .direct))
			}
		}
		if !cleanup.isEmpty { await node.cleanupFailed(cleanup) }
	}

	func restart(_ reason: NodeRestart) {
		guard restartReason == nil else { return }
		restartReason = reason
		requestRestart.finish()
	}

	nonisolated func advertiseServices(hash: String) {
		servicesHashUpdates.yield(hash)
	}

	nonisolated func publishPreferences() {
		requestPreferences.yield()
	}

	func droppedInboundPackets() async -> UInt64 {
		await stack.droppedIngressPackets
	}

	func ping(controlID: Int64, timeout: Duration) async throws(NodeError) -> DiscoPingReply? {
		guard let io else { throw .stopped }
		guard let peer = await peers.peerID(.controlID(controlID)) else { throw .nameNotFound }
		do {
			return try await peers.ping(peer, transport: .init(1), timeout: timeout) { datagram in
				// A failed path is one unanswered ping; others may still reply.
				try? await io.send(datagram)
			}
		} catch {
			throw .service(error, in: .peers)
		}
	}

	func apply(_ preferences: NodePreferences) async {
		await peers.updateRoutePolicy(preferences.routePolicy)
	}

	func currentPath(controlID: Int64) async throws(NodeError) -> DiscoPingPath? {
		guard let peer = await peers.peerID(.controlID(controlID)) else { throw .nameNotFound }
		return await peers.currentPath(peer)
	}

	func networkMeasurement() async throws(NodeError) -> NodeNetworkMeasurement {
		guard let regions = await checks.measurement() else {
			throw Task.isCancelled ? .cancelled : .stopped
		}
		return await NodeNetworkMeasurement(
			regions: regions,
			homeRegion: home.homeRegion,
			publicAddress: stun.mappedAddress,
			ipv6: hasIPv6
		)
	}

	/// Go's `doLoginOrRegen` regenerates on every expiry and gives up only when
	/// the replacement key is itself rejected before any successful login.
	private var mayRegenerate: Bool { expiredKey == nil || registered }

	private func noteRegistered() { registered = true }

	private func runControl(node: TailscaleNode) async throws(NodeError) {
		let controlURL = configuration.registration.controlURL
		let lockHead = try await node.lock.open(at: lockFile, for: keys.networkLockKeys.publicKey)
		do {
			try await control.updateTailnetLockHead(lockHead)
		} catch {
			throw .service(error, in: .control)
		}
		let registration: LockRegistration
		do {
			registration = try LockRegistration(
				authKey: authKey,
				nodeKey: keys.nodeKeys.publicKey,
				networkLockKey: keys.networkLockKeys.privateKey,
				expiredSignature: expiredKey?.signature
			)
		} catch {
			// The auth key carries a signature that is not a credential.
			await node.rejectAuthorization()
			throw .authKeyRejected
		}
		if let failure = registration.resigningFailure {
			Logger.current.warning(
				"Tailnet Lock could not sign the new node key; peers may refuse this node",
				metadata: ["failure": "\(failure)"]
			)
		}
		do {
			try await control.run(
				to: controlAddress,
				configuration: configuration.registration,
				machineKey: keys.machineKeys.privateKey,
				networkLockKey: keys.networkLockKeys.publicKey,
				authKey: registration.authKey,
				oldNodeKey: expiredKey?.publicKey,
				nodeKeySignature: registration.nodeKeySignature,
				trustRoots: trustRoots,
				proxies: configuration.proxyConfiguration,
				clock: clock,
				unixTime: unixTime,
				onAuthorization: { response in
					switch response {
					case .authorized:
						await self.noteRegistered()
						await node.publishAuthorization(.authorized)
					case .machineApprovalRequired:
						await self.noteRegistered()
						await node.publishAuthorization(.machineApprovalRequired)
					case .interactiveAuthRequired(let url):
						// Go never asks a client to open a URL that fails this check (CR7);
						// registration still follows it up, and the node keeps waiting.
						if AuthURLPolicy.allows(url, controlURL: controlURL) {
							await node.publishAuthorization(.interactiveRequired(url: url))
						}
					case .keyRejected: await node.rejectAuthorization()
					}
				},
				c2n: Self.c2nRouter(node: node),
				onUpdate: { update in await self.apply(update, node: node) }
			)
		} catch {
			if case .registration(.nodeKeyExpired(let signature)) = error { returnedSignature = signature }
			throw .control(error)
		}
	}

	/// The c2n handlers this node serves: Go's standard set and the
	/// Tailscale Services it hosts.
	private static func c2nRouter(node: TailscaleNode) -> C2NRouter {
		var router = C2NRouter.standard
		router.registerVIPServices { await node.serviceHosting.services }
		return router
	}

	/// Go's `tkaSyncIfNeeded` and `tkaFilterNetmapLocked`: every map passes the lock
	/// before anything else in this node sees its peers.
	private func applyLock(
		to update: ControlLifecycleUpdate,
		node: TailscaleNode
	) async -> ControlLifecycleUpdate {
		let result = await node.lock.apply(
			update.snapshot,
			control: LockControlClient(nodeKey: keys.nodeKeys.publicKey) { [control] path, body throws(LockSyncError) in
				do throws(RegistrationError) {
					return try await control.requestTailnetLock(path: path, body: body)
				} catch {
					throw error == .cancelled ? .cancelled : .unavailable
				}
			},
			now: Int64(unixTime().components.seconds)
		)
		if let issue = result.issue { await node.recordNetworkIssue(issue) }
		do {
			try await control.updateTailnetLockHead(result.head)
		} catch {
			// The session closed; the next map request carries the head.
			Logger.current.debug("Tailnet Lock head was not sent", metadata: ["failure": "\(error)"])
		}
		await node.tailnetLockChanged(result.status)
		return update.replacing(snapshot: result.snapshot)
	}

	private func apply(
		_ received: ControlLifecycleUpdate,
		node: TailscaleNode
	) async -> Bool {
		guard !Task.isCancelled else { return false }
		// A keepalive leaves the netmap unchanged; control sends one
		// about every minute. Re-applying it re-sorted and re-upserted every
		// peer, rebuilt routes and the public node's indexes. The session already
		// re-armed its watchdog and applied any dial plan it carried.
		guard !received.response.keepAlive || received.replacesPrevious else { return true }
		let update = await applyLock(to: received, node: node)
		// Go's NeedsLogin while the node's own key is expired: an empty dataplane,
		// with the control and relay connections and the network map kept.
		let (visible, dataplane, change) = selfKey.apply(update, unixTime: unixTime())
		await peers.apply(dataplane)
		await relays.apply(update)
		await stun.apply(update)
		await checks.apply(update)
		switch change {
		case .expired: await node.publishAuthorization(.keyExpired)
		case .extended(let approved): await node.publishAuthorization(approved ? .authorized : .machineApprovalRequired)
		case nil: break
		}
		if let local = update.snapshot.node {
			// Go's controlknobs follow every map that carries the self node.
			if offload.update(UDPOffloadSwitches(node: local)) { await io?.direct.applyReceiveAggregation() }
			await io?.direct.allowUPnP(!local.has(.disableUPnP))
			// An administrator approved the device: Go reads this from the self node.
			if local.machineAuthorized { await node.approveMachine() }
			do {
				try await stack.setAddresses(local.addresses.map(\.prefix.address), services: local.serviceAddressNames)
			} catch {
				await node.fail(.socket(error))
				return false
			}
		}
		await node.receive(visible, stack: stack, observedAt: unixTime())
		return !Task.isCancelled
	}
}
