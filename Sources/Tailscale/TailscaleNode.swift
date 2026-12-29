// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
import ControlNative
import Dataplane
import DataplaneNative
import Logging
import Netstack
import NIOSSL

/// An embedded tailnet node shared by application clients. Run the service as a
/// structured child task while sibling tasks query it or use its sockets.
/// Start with <doc:NetworkArchitecture> for the packet path, or
/// <doc:SwiftConcurrency> for the node's service ownership and shutdown model.
public actor TailscaleNode {
	enum Phase {
		case created, running, stopping, stopped
	}

	private enum AuthCompletion: Sendable {
		case value(Authorization)
		case failure(NodeError)

		func get() throws(NodeError) -> Authorization {
			switch self {
			case .value(let value): return value
			case .failure(let error): throw error
			}
		}
	}

	/// The construction-time options; `setHostname(_:)` updates the hostname so
	/// a restarted runtime keeps it.
	var configuration: NodeConfiguration
	/// The identity the next runtime starts with, until the node stops.
	var identity: NodeIdentity?
	var logouts = LogoutProgress()
	let onIdentityChange: (@Sendable (borrowing NodeIdentity) async -> Void)?
	var authKey: String?
	var snapshot: NetmapSnapshot?
	/// The running runtime, replaced when it restarts after a logout or key expiry.
	var services: any NodeServices?
	var certificateDNS: DNSConfig?
	/// The tailnet's lock, kept across runtime restarts.
	let lock = NodeLock()
	var stack: UserspaceStack?
	/// The Tailscale Services this node's listeners host, across restarts.
	var serviceHosting = ServiceHosting()
	/// Shared by every socket opened on `stack`; replaced at each restart.
	var socketLifetime = SocketLifetime()
	/// Counts from runtimes that ended, so statistics survive a restart.
	var retiredStatistics = NodeStatistics()
	private(set) var phase = Phase.created
	/// Set while a runtime ends for a logout or key regeneration and its
	/// replacement has not started. Its services wind down as during shutdown.
	private(set) var restarting = false
	var terminalError: NodeError?
	private(set) var lastNetworkIssue: NodeError?
	public private(set) var state = NodeState()
	var database = PeerDatabase()
	var magicDNS = MagicDNS()
	var selfInfo: NodeInfo?
	var peerInfos: [Int64: NodeInfo] = [:] { didSet { orderedPeerInfos = nil } }
	/// ``peerInfos`` by ID, sorted once for every `peerUpdates()` reader.
	var orderedPeerInfos: [NodeInfo]?
	var peerRevision: UInt64 = 0
	var stateRevision: UInt64 = 0
	var mapWaiters: [UInt64: AsyncStream<Void>.Continuation] = [:]
	var peerWaiters: [UInt64: AsyncStream<Void>.Continuation] = [:]
	var stateWaiters: [UInt64: AsyncStream<Void>.Continuation] = [:]
	var publishedExitNodeStatus = ExitNodeStatus()
	var exitNodeRevision: UInt64 = 0
	var exitNodeWaiters: [UInt64: AsyncStream<Void>.Continuation] = [:]
	/// The current runtime's installed exit routes; nil before it reports.
	var exitRoute: ExitRouteState?
	/// Counts changes of DNS policy. A lookup that a change overtook starts again.
	private(set) var dnsRevision: UInt64 = 0
	/// The current revision's policy, compiled at its first use.
	var dnsPolicy: DNSPolicy?
	/// Lookups to stop when the policy changes.
	var dnsWaiters: [UInt64: AsyncStream<Void>.Continuation] = [:]
	/// Public answers through the exit node, for the current revision.
	var publicAnswers = PublicAnswerCache()
	/// The client TLS configuration for `https://` resolvers, made on first use.
	var dohContext: NIOSSLContext?
	/// Replaces the forwarded-lookup transport in tests.
	var dnsExchange: any DNSExchange?
	/// Replaces the host resolver in tests.
	var hostAddressLookup: (@Sendable (String) async -> IPAddress?)?
	/// Lookup and connection timers; tests replace them with a manual clock.
	var timers = NodeTimers.continuous
	private var authorizationResult: AuthCompletion?
	private var nextID: UInt64 = 0
	private var authorizationWaiters: [UInt64: AsyncStream<AuthCompletion>.Continuation] = [:]
	private var stopWaiters: [UInt64: AsyncStream<Void>.Continuation] = [:]
	private var shutdownWaiters: [CheckedContinuation<Void, Never>] = []
	private var cleanupErrors: [NodeError] = []

	/// Creates a dormant node. `run()` owns network work; this initializer only
	/// validates configuration and transfers private identity into the actor.
	///
	/// When control reports that the node key has expired, the node generates a
	/// new node key (machine and network-lock keys are kept), registers again with
	/// the old key named, and restarts its network services, as Go's client does;
	/// sockets opened before the restart close. An identity loaded from a key file
	/// is saved back to that file. `onIdentityChange` receives the updated identity
	/// so an application that stores identities itself can persist it; without
	/// either, the new key is lost when the process exits.
	public init(
		configuration: NodeConfiguration = .init(),
		identity: consuming NodeIdentity = .init(),
		authKey: String? = nil,
		onIdentityChange: (@Sendable (borrowing NodeIdentity) async -> Void)? = nil
	) throws(NodeError) {
		var configuration = configuration
		guard let url = ConfigurationURL.parse(configuration.controlURL) else {
			throw .invalidConfiguration
		}
		do { _ = try ControlEndpoint(url) } catch {
			throw .invalidConfiguration
		}
		configuration.controlURL = url
		self.configuration = configuration
		// A startup selection blocks internet traffic until the first map applies it.
		publishedExitNodeStatus = ExitNodeStatus(
			selection: configuration.preferences.selectedExitNodeID.map { .pending(stableID: $0) } ?? .off
		)
		self.identity = consume identity
		self.authKey = authKey
		self.onIdentityChange = onIdentityChange
	}

	/// Suspends for the node's entire lifetime, including cleanup. Reconnects
	/// occur inside this scope; a node instance may be run only once. Control and
	/// relay diagnostics go to the calling task's `Logger.current`, with a
	/// `tailscale.node` metadata value (the hostname, or else the node public key);
	/// bind a logger with swift-log's `withLogger` around this call.
	public func run() async throws(NodeError) {
		try await run(onStarted: {})
	}

	/// Sibling lifecycle adapters use this ownership notification before requesting
	/// graceful shutdown. Failed or cancelled acquisition never invokes the hook.
	@_spi(AdapterSupport) public func run(onStarted: @Sendable () -> Void) async throws(NodeError) {
		try await run(onStarted: onStarted) { node throws(NodeError) in
			try await node.runNative(clock: ContinuousClock())
		}
	}

	func run(
		onStarted: @Sendable () -> Void = {},
		service: @escaping @Sendable (TailscaleNode) async throws(NodeError) -> Void
	) async throws(NodeError) {
		// Name this node in every log line its services write, so a process running
		// several nodes keeps their diagnostics apart. Public identifiers only.
		let label = configuration.hostname.flatMap { $0.isEmpty ? nil : $0 } ?? identity?.nodePublicKey ?? ""
		try await withLogger(mergingMetadata: ["tailscale.node": .string(label)]) { _ async throws(NodeError) in
			try await runScoped(onStarted: onStarted, service: service)
		}
	}

	private func runScoped(
		onStarted: @Sendable () -> Void,
		service: @escaping @Sendable (TailscaleNode) async throws(NodeError) -> Void
	) async throws(NodeError) {
		guard phase != .stopped else { throw .stopped }
		guard phase == .created else { throw .alreadyStarted }
		guard !Task.isCancelled else {
			finish(error: .cancelled)
			throw .cancelled
		}
		phase = .running
		state.phase = .running
		stateChanged()
		onStarted()
		var failures = await withTaskGroup(of: NodeError?.self) { group in
			group.addTask {
				do throws(NodeError) {
					try await service(self)
					if await self.phase == .running, !Task.isCancelled {
						return .serviceEnded(.forwarding)
					}
					return nil
				} catch {
					return error
				}
			}
			group.addTask {
				await self.waitForStopRequest()
				return nil
			}
			var results: [NodeError] = []
			if let result = await group.next() ?? nil { results.append(result) }
			group.cancelAll()
			for await result in group {
				if let result { results.append(result) }
			}
			return results
		}
		// Without a cancellation shield, both the `logout()` caller and the service
		// task can be cancelled before the new identity is saved. Shutdown does not
		// cancel this scope.
		if case .failed(.cancelled) = logouts.outcome {
			do throws(NodeError) { try await replaceLogin() } catch { failures.append(error) }
		}
		// Joining cancellation must not replace the failure that caused shutdown.
		var result: NodeError? =
			terminalError ?? failures.first(where: { $0 != .cancelled })
			?? (Task.isCancelled || phase == .running && failures.contains(.cancelled) ? .cancelled : nil)
		if !cleanupErrors.isEmpty {
			result = .cleanup(primary: result, failures: exchange(&cleanupErrors, with: []))
		}
		finish(error: result)
		if let result { throw result }
	}

	/// Waits for authorization without taking ownership of the service. Cancelling
	/// this call only removes this caller. A rejected key throws authKeyRejected.
	public func authorization() async throws(NodeError) -> Authorization {
		guard !Task.isCancelled else { throw .cancelled }
		if let authorizationResult { return try authorizationResult.get() }
		let id = allocateID()
		let (stream, continuation) = AsyncStream<AuthCompletion>.makeStream(bufferingPolicy: .bufferingOldest(1))
		authorizationWaiters[id] = continuation
		defer { authorizationWaiters.removeValue(forKey: id)?.finish() }
		var iterator = stream.makeAsyncIterator()
		guard let result = await iterator.next(), !Task.isCancelled else { throw .cancelled }
		return try result.get()
	}

	/// Stops the node and waits for its run scope to join all children. Repeated
	/// calls join the same cleanup. A cancelled shutdown caller still joins it.
	/// Service and cleanup failures remain owned by `run()` and the final state.
	public func shutdown() async {
		requestShutdown()
		await waitForShutdown()
	}

	/// Stops and joins the node, reporting whether completion was observed before
	/// the deadline. A timeout returns false after cleanup joins: it is not an
	/// absolute return deadline. Cancellation throws only after the same join.
	/// A dormant/already stopped node returns true without starting a timer.
	/// Service and cleanup failures remain owned by `run()` and the final state.
	public func shutdown(timeout: Duration) async throws(NodeError) -> Bool {
		try await shutdown(timeout: timeout, clock: ContinuousClock())
	}

	func shutdown<C: Clock<Duration>>(
		timeout: Duration,
		clock: C
	) async throws(NodeError) -> Bool {
		let deadline = clock.now.advanced(by: timeout)
		requestShutdown()
		let alreadyStopped = phase == .stopped
		await waitForShutdown()
		guard !Task.isCancelled else { throw .cancelled }
		// Shutdown has already requested cancellation and must join cleanup even
		// after expiry. A separate timer cannot change that work or the return
		// bound; comparing the injected clock after joining supplies the outcome.
		return alreadyStopped || clock.now < deadline
	}

	private func requestShutdown() {
		if phase == .created {
			finish(error: nil)
			return
		}
		guard phase == .running else { return }
		phase = .stopping
		state.phase = .stopping
		stateChanged()
		for continuation in stopWaiters.values { continuation.finish() }
		publish(.failure(terminalError ?? .stopped))
	}

	private func waitForShutdown() async {
		guard phase != .stopped else { return }
		// A checked continuation waits for explicit resumption, even in an
		// already-cancelled task. No cancellation shield is needed for this join.
		await withCheckedContinuation { shutdownWaiters.append($0) }
	}

	var pendingAuthorizationCount: Int { authorizationWaiters.count }
	var pendingShutdownCount: Int { shutdownWaiters.count }

	/// Expected teardown: shutdown, or a runtime restart for a logout or key
	/// regeneration. Services may observe closed siblings before their own
	/// cancellation arrives, because a task group cancels children one by one.
	var windingDown: Bool { phase == .stopping || restarting }

	/// A node-key-expiry restart ends the runtime that owns `stack`. Forget it
	/// and the self node, so dials and queries wait for the replacement
	/// runtime's first map instead of failing with `stopped`, the error of a
	/// terminally stopped node.
	func beginRestart() {
		restarting = true
		// Before the old runtime closes its stack, so its sockets report
		// `restarted`, not the terminal `stopped`.
		socketLifetime.markRestarted()
		socketLifetime = SocketLifetime()
		stack = nil
		selfInfo = nil
		exitRoute = nil
		state.restartCount += 1
		stateChanged()
		exitNodeChanged()
	}

	func endRestart() {
		restarting = false
	}

	/// A callback that cannot throw forwards the failure to the run owner here.
	func fail(_ error: NodeError) {
		guard phase != .stopped else { return }
		if error == .cancelled, windingDown { return }
		terminalError = terminalError ?? error
		phase = .stopping
		state.phase = .stopping
		state.failure = terminalError
		stateChanged()
		for continuation in stopWaiters.values { continuation.finish() }
	}

	func packetFailed(
		_ error: any Error,
		in service: NodeComponent
	) {
		if let peerError = error as? PeerRuntimeError,
			case .stopped = peerError,
			Task.isCancelled || windingDown
		{
			// Preserve the peer runtime's shutdown signal until the node can
			// inspect cancellation and its own lifecycle. An explicit service
			// failure must still propagate, even while joining shutdown.
			return
		}
		packetFailed(.service(error, in: service))
	}

	func packetFailed(_ error: NodeError) {
		if error == .cancelled, Task.isCancelled {
			// Discovery races sends against changed inputs and joins the losing
			// child. Its cooperative cancellation must not stop the owning node.
			// run() still reports parent cancellation; real failures propagate.
			return
		}
		if error == .stopped, windingDown {
			// An in-flight relay read can reach the closed stack before its own
			// cancellation arrives. Closure is expected while joining shutdown;
			// it remains fatal while running, and other failures still propagate.
			return
		}
		if error.isRecoverablePacketFailure {
			// Existing UDP/DERP runners own reconnection. UDP loss is permitted;
			// retain the reason for observers instead of claiming packet delivery.
			recordNetworkIssue(error)
		} else {
			fail(error)
		}
	}

	func recordNetworkIssue(_ error: NodeError) {
		lastNetworkIssue = error
		// NodeUpdates publishes the latest value: a repeated issue is not a change.
		guard state.lastNetworkIssue != error else { return }
		state.lastNetworkIssue = error
		stateChanged()
	}

	func tailnetLockChanged(_ status: TailnetLockStatus?) {
		guard state.tailnetLock != status else { return }
		state.tailnetLock = status
		stateChanged()
	}

	func cleanupFailed(_ errors: [NodeError]) {
		cleanupErrors.append(contentsOf: errors)
	}

	func runService(
		_ service: NodeComponent,
		operation: @Sendable () async throws(any Error) -> Void
	) async {
		do {
			try await operation()
			// A child may finish after the stop signal but before task cancellation
			// reaches it. That normal return is expected during requested shutdown;
			// the catch path still forwards actual failures from closing services.
			if phase == .running, !restarting, !Task.isCancelled { fail(.serviceEnded(service)) }
		} catch is NodeKeyRegeneration {
			// Control asked for a new node key; the owner restarts the runtime with it.
		} catch PeerRuntimeError.stopped where Task.isCancelled {
			// The peer runner stops shared state in its defer. A cancelled
			// discovery sibling can observe that stop before its cancellation.
			// Only this lifecycle signal is expected; clock/tunnel errors and
			// explicit NodeError failures still reach the owner below.
		} catch {
			let failure = NodeError.service(error, in: service)
			if failure == .cancelled, Task.isCancelled || windingDown {
				// This child was cancelled by its owning scope; run() decides
				// whether that means requested shutdown or caller cancellation.
				return
			}
			if failure == .stopped, windingDown {
				// As in packetFailed: a relay delivery can reach the closed stack after
				// the stop request but before this child's cancellation. That closure is
				// expected while joining shutdown and remains fatal while running.
				return
			}
			if let terminalError {
				// Joining a failed sibling must retain this child's real failure,
				// even when cancellation has already reached the child.
				// A callback may already have published this very failure (for
				// example auth rejection); do not report it twice during unwind.
				if failure != terminalError { cleanupFailed([failure]) }
			} else {
				fail(failure)
			}
		}
	}

	func receive(
		_ snapshot: NetmapSnapshot,
		stack: UserspaceStack,
		observedAt: Duration = .zero,
		peerStatuses: [Int64: NodeStatus] = [:],
		selfStatus: NodeStatus? = nil
	) {
		// A runtime that is being replaced cannot bring its login back.
		guard phase == .running, !restarting else { return }
		database.retain { _, node in snapshot.peers[node.id] != nil }
		var infos: [Int64: NodeInfo] = [:]
		let peers = snapshot.peers.values.sorted { $0.id < $1.id }
		for node in peers {
			database.upsert(node)
			infos[node.id] = NodeInfo(
				node,
				observedAt: observedAt,
				status: peerStatuses[node.id],
				user: snapshot.userProfiles[node.user].map(UserInfo.init)
			)
		}
		peerInfos = infos
		if let local = snapshot.node {
			selfInfo = NodeInfo(
				local,
				observedAt: observedAt,
				status: selfStatus,
				user: snapshot.userProfiles[local.user].map(UserInfo.init)
			)
		}
		self.snapshot = snapshot
		magicDNS = MagicDNS(snapshot: snapshot, orderedPeers: peers)
		// Nothing depends on a policy that was never compiled.
		if let dnsPolicy {
			let policy = makeDNSPolicy(for: snapshot)
			if policy != dnsPolicy {
				dnsPolicyChanged()
				self.dnsPolicy = policy
			}
		}
		self.stack = stack
		peerRevision += 1
		for continuation in mapWaiters.values { continuation.finish() }
		for continuation in peerWaiters.values { continuation.finish() }
		exitNodeChanged()
	}

	func publishAuthorization(_ value: Authorization) {
		guard phase == .running, !restarting else { return }
		state.authorization = value
		stateChanged()
		publish(.value(value))
	}

	/// The self node in a netmap is authorized after registration reported that an
	/// administrator must approve it.
	func approveMachine() {
		guard state.authorization == .machineApprovalRequired else { return }
		publishAuthorization(.authorized)
	}

	/// After a logout, the old login's authorization and network map no longer
	/// apply: queries wait for the next map and `authorization()` for the next
	/// outcome, normally `.interactiveRequired(url:)`.
	func forgetLogin() {
		authorizationResult = nil
		state.authorization = nil
		stateChanged()
		snapshot = nil
		selfInfo = nil
		peerInfos = [:]
		database.retain { _, _ in false }
		magicDNS = MagicDNS()
		certificateDNS = nil
		dnsPolicyChanged()
		peerRevision += 1
		for continuation in peerWaiters.values { continuation.finish() }
		exitNodeChanged()
	}

	/// A rejected key is terminal: move to `.stopping` with the failure published,
	/// as any other service failure does, before the control child unwinds.
	func rejectAuthorization() {
		guard phase == .running, !restarting else { return }
		fail(.authKeyRejected)
		publish(.failure(.authKeyRejected))
	}

	func waitForStopRequest() async {
		guard phase == .running, !Task.isCancelled else { return }
		let id = allocateID()
		let (stream, continuation) = AsyncStream<Void>.makeStream()
		stopWaiters[id] = continuation
		defer { stopWaiters.removeValue(forKey: id)?.finish() }
		var iterator = stream.makeAsyncIterator()
		_ = await iterator.next()
	}

	private func finish(error: NodeError?) {
		phase = .stopped
		terminalError = error
		state.phase = .stopped
		state.failure = terminalError
		stateChanged()
		for continuation in mapWaiters.values { continuation.finish() }
		for continuation in peerWaiters.values { continuation.finish() }
		for continuation in exitNodeWaiters.values { continuation.finish() }
		publish(.failure(terminalError ?? .stopped))
		identity = nil
		authKey = nil
		stack = nil
		services = nil
		for continuation in stopWaiters.values { continuation.finish() }
		stopWaiters.removeAll()
		for continuation in shutdownWaiters { continuation.resume() }
		shutdownWaiters.removeAll()
	}

	private func publish(_ result: AuthCompletion) {
		authorizationResult = result
		let pending = authorizationWaiters
		authorizationWaiters.removeAll(keepingCapacity: true)
		for continuation in pending.values {
			continuation.yield(result)
			continuation.finish()
		}
	}

	func dnsPolicyChanged() {
		dnsRevision += 1
		dnsPolicy = nil
		publicAnswers = PublicAnswerCache()
		for continuation in dnsWaiters.values { continuation.finish() }
	}

	func allocateID() -> UInt64 {
		defer { nextID += 1 }
		return nextID
	}

	func stateChanged() {
		stateRevision += 1
		for continuation in stateWaiters.values { continuation.finish() }
	}
}
