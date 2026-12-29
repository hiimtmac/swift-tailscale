// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
import Control
import Keys
import Netstack
import PlatformFoundation
import Tunnel

private enum BrowserSessionOutcome<Value: Sendable>: Sendable {
	case completed(Value)
	case workerStopped
}

/// One node owns control, relays, routing and a userspace stack. Application
/// operations run once; transport recovery never repeats their closures.
@MainActor
final class BrowserTailnetSession {
	let clock: BrowserClock
	let configuration: BrowserConfiguration
	let identity: NodeState
	let engine: BrowserPacketEngine<BrowserClock>
	let controlEndpoint: BrowserControlEndpoint
	let stack: UserspaceStack
	let stateChanged = BrowserStateSignal()
	let relayChanges: AsyncStream<Void>
	let relaySignal: AsyncStream<Void>.Continuation
	var control: BrowserControlSession?
	let lock: BrowserTailnetLock
	var directory: BrowserPeerDirectory
	var relays: [Int: BrowserRelaySession]
	var desiredRelays: Set<Int>
	var relayActivity: [Int: BrowserClock.Instant] = [:]
	var relayRevisions: [Int: UInt64] = [:]
	var exhaustedRelays: Set<Int> = []
	var homeRegion: Int
	var controlReady = true
	var streams: [UInt64: BrowserStreamScope] = [:]
	var destinations: [UInt64: BrowserDestination] = [:]
	var streamSerial: UInt64 = 0
	var eventWake: AsyncStream<Void>.Continuation?
	var stopped = false
	var running = false
	let identityCreated: Bool
	var nodeID: Int64 { directory.snapshot.node?.id ?? 0 }

	private init(
		clock: BrowserClock,
		configuration: BrowserConfiguration,
		controlEndpoint: BrowserControlEndpoint,
		identity: consuming NodeState,
		control: BrowserControlSession,
		lock: BrowserTailnetLock,
		snapshot: NetmapSnapshot,
		home: Int,
		relay: BrowserRelaySession,
		created: Bool
	) {
		self.clock = clock
		self.configuration = configuration
		self.controlEndpoint = controlEndpoint
		var stackConfiguration = NetstackConfiguration()
		// Retain the small browser rings, but adopt the existing node policy
		// for releasing abandoned TCP sockets after their owner closes.
		stackConfiguration.tcpOrphanRetries = 8
		stackConfiguration.tcpOrphanFinWait2Seconds = 60
		stackConfiguration.applyLivenessBounds()
		stackConfiguration.randomizesTCPSequences = true
		stack = UserspaceStack(configuration: stackConfiguration)
		engine = BrowserPacketEngine(key: identity.nodeKeys.privateKey.clone(), clock: clock)
		self.identity = identity
		self.control = control
		self.lock = lock
		directory = BrowserPeerDirectory(snapshot: snapshot)
		homeRegion = home
		relays = [home: relay]
		desiredRelays = [home]
		identityCreated = created
		(relayChanges, relaySignal) = AsyncStream<Void>.makeStream(bufferingPolicy: .bufferingNewest(1))
		engine.apply(snapshot)
	}

	static func connect(
		authKey: String,
		configuration: BrowserConfiguration,
		clock: BrowserClock = BrowserClock()
	) async throws(BrowserClientError) -> BrowserTailnetSession {
		try configuration.validate()
		guard let server = configuration.controlServer,
			BrowserHTTPSClient.validTrustRoots(configuration.trustRoots)
		else { throw .invalidConfiguration }
		let endpoint = BrowserControlEndpoint(server: server)
		guard !Task.isCancelled else { throw .cancelled }
		Self.diagnose("identity")
		let identity: BrowserIdentity
		do {
			identity = try await loadBrowserIdentity(scope: configuration.identityScope)
		} catch { throw .connectionFailed }
		guard !Task.isCancelled else { throw .cancelled }
		Self.diagnose("registration")
		let lock = BrowserTailnetLock()
		let control = try await BrowserControlSession.enroll(
			identity: identity.node,
			endpoint: endpoint,
			authKey: authKey,
			registration: configuration.registration,
			homeRegion: configuration.preferredRelayRegion ?? 0,
			lock: lock
		)
		var selectedRelay: BrowserRelaySession?
		do {
			Self.diagnose("initial map")
			let snapshot = try await control.nextSnapshot()
			guard snapshot.node != nil, let map = snapshot.derpMap else {
				throw BrowserHostFailure(message: "Missing node or relay map")
			}
			Self.diagnose("relay selection")
			var selectedHome: Int?
			for id in BrowserRelayPolicy.homeCandidates(map, preferred: configuration.preferredRelayRegion).prefix(
				4
			) {
				try requireBrowser(!Task.isCancelled, "Browser connection cancelled")
				guard let region = map.regions[id] else { continue }
				do {
					selectedRelay = try await openRegion(
						region,
						key: identity.node.nodeKeys.clone(),
						preferred: true
					)
					selectedHome = id
					break
				} catch {
					// A failed eligible region does not prevent trying the next one.
					try requireBrowser(!Task.isCancelled, "Browser connection cancelled")
				}
			}
			guard let home = selectedHome, let relay = selectedRelay else {
				throw BrowserHostFailure(message: "No browser relay available")
			}
			// Streaming map requests are read-only, so the actually authenticated
			// home is published with an OmitPeers update on a second stream of the
			// same connection. Enrolling again downloaded the whole map twice (P6).
			if home != configuration.preferredRelayRegion {
				Self.diagnose("home announcement")
				try await control.announce(home: home)
			}
			try requireBrowser(!Task.isCancelled, "Browser connection cancelled")
			// The home came from this snapshot's map; only the key can lapse meanwhile.
			guard let local = snapshot.node, !local.expired else {
				throw BrowserHostFailure(message: "Node key expired during setup")
			}
			Self.diagnose("ready")
			return BrowserTailnetSession(
				clock: clock,
				configuration: configuration,
				controlEndpoint: endpoint,
				identity: identity.node,
				control: control,
				lock: lock,
				snapshot: snapshot,
				home: home,
				relay: relay,
				created: identity.created
			)
		} catch {
			control.stop()
			selectedRelay?.stop()
			if Task.isCancelled { throw .cancelled }
			throw .connectionFailed
		}
	}

	func stop() {
		guard !stopped else { return }
		stopped = true
		BrowserCoreHost.transport.cancelPendingOperations()
		control?.stop()
		for relay in relays.values { relay.stop() }
		relaySignal.finish()
		stateChanged.pulse()
		eventWake?.finish()
	}

	func checkRunning() throws(BrowserClientError) {
		guard !Task.isCancelled else { throw .cancelled }
		guard running, !stopped else { throw .closed }
	}

	func run<Value: Sendable>(
		operation: @escaping @MainActor @Sendable (BrowserTailnetSession) async throws(any Error) -> Value
	) async throws(any Error) -> Value {
		try requireBrowser(!running && !stopped, "Browser node already running or closed")
		running = true
		defer { running = false }
		return try await withThrowingTaskGroup(of: BrowserSessionOutcome<Value>.self) { group in
			let (cancellation, keepAlive) = AsyncStream<Void>.makeStream()
			defer { keepAlive.finish() }
			group.addTask {
				var iterator = cancellation.makeAsyncIterator()
				_ = await iterator.next()
				await self.stop()
				await self.stack.close()
				return .workerStopped
			}
			group.addTask {
				try await self.stack.run(clock: self.clock); return .workerStopped
			}
			group.addTask {
				try await self.runControl(); return .workerStopped
			}
			group.addTask {
				await self.runRelays(); return .workerStopped
			}
			group.addTask {
				try await self.readStack(); return .workerStopped
			}
			group.addTask {
				try await self.runEvents(); return .workerStopped
			}
			do {
				try await stack.setAddresses(directory.snapshot.node!.addresses.map(\.ip.address))
				group.addTask { try await .completed(operation(self)) }
				guard let outcome = try await group.next(), case .completed(let value) = outcome else {
					throw BrowserClientError.closed
				}
				stop()
				await stack.close()
				group.cancelAll()
				// Cleanup failures cannot replace a completed application's value.
				while !group.isEmpty { do { _ = try await group.next() } catch {} }
				return value
			} catch {
				stop()
				await stack.close()
				group.cancelAll()
				// Preserve the initiating application or worker failure.
				while !group.isEmpty { do { _ = try await group.next() } catch {} }
				throw error
			}
		}
	}

	func readStack() async throws(any Error) {
		while let packets = try await stack.receive() {
			try await deliver(engine.outbound(packets, unixTime: Self.unixTime))
			eventWake?.finish()
		}
	}

	func deliver(_ output: consuming BrowserPacketOutput) async throws(any Error) {
		let output = consume output
		for packet in output.relay {
			guard let peer = directory.peer(for: packet.peer),
				let region = BrowserRelayPolicy.peerRegion(peer)
			else { continue }
			requestRelay(region)
			guard let relay = relays[region] else { continue }
			do {
				try await relay.send(to: packet.peer, bytes: packet.bytes)
				if relays[region] === relay { relayActivity[region] = clock.now }
			} catch {
				// DERP delivery is lossy across reconnects. TCP/WireGuard own their
				// retransmission; never replay an application operation here.
				relay.stop()
			}
		}
		try await stack.send(output.local)
	}

	func runEvents() async throws(any Error) {
		while !stopped, !Task.isCancelled {
			reconcileRelays()
			try await deliver(engine.events(unixTime: Self.unixTime))
			let (changes, signal) = AsyncStream<Void>.makeStream()
			eventWake = signal
			let deadline = [engine.nextEvent, nextRelayExpiry].compactMap(\.self).min()
			try await withThrowingTaskGroup(of: Void.self) { group in
				group.addTask {
					var iterator = changes.makeAsyncIterator(); _ = await iterator.next()
				}
				if let deadline { group.addTask { try await self.clock.sleep(until: deadline, tolerance: .zero) } }
				defer { group.cancelAll() }
				_ = try await group.next()
			}
			eventWake = nil
		}
	}

	private static func diagnose(_ stage: String) {
		BrowserCoreHost.provider.diagnose(stage)
	}

	static var unixTime: Duration { .seconds(Date().timeIntervalSince1970) }
}
