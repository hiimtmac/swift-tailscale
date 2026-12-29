// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Control
package import Logging
package import Metrics
import PlatformFoundation

/// One structured runner owns the connection. Network awaits release the actor
/// so local endpoint/DERP updates can proceed alongside map polling.
/// Retry backoff, dial plans and downstream refresh: <doc:ReconnectLifecycle>.
package actor ControlLifecycle {
	let logger: Logger
	private let metrics: ConnectionMetrics?
	private let retryDelay: @Sendable (_ failures: Int) -> Duration
	private var started = false
	private(set) var request: MapRequest
	private(set) var active: any ControlSessionTransport?
	/// The last ping request URL, so a repeated request is answered once (Go's `lastPingURL`).
	var lastPingURL: String?
	/// Where map responses hand c2n requests to the answering task while running.
	var c2nPings: AsyncStream<PingRequest>.Continuation?
	private var nextUpdate: UInt64 = 0
	private var updateOwner: UInt64?
	private var pendingUpdates: [UInt64: AsyncStream<Void>.Continuation] = [:]

	var pendingUpdateCount: Int { pendingUpdates.count }

	package func setCertificateDNS(
		name: String,
		value: String
	) async throws(CertificateControlError) {
		guard !Task.isCancelled else { throw .cancelled }
		guard let active else { throw .unavailable }
		try await active.setCertificateDNS(name: name, value: value)
	}

	/// `retryDelay` maps the count of consecutive failed sessions to the wait
	/// before the next attempt; it defaults to Go's control backoff.
	package init(
		request: MapRequest,
		logger: Logger = .current,
		metrics: any MetricsFactory? = nil,
		retryDelay: @escaping @Sendable (_ failures: Int) -> Duration = ControlBackoff.goSchedule
	) {
		self.logger = logger
		self.retryDelay = retryDelay
		self.metrics = metrics.map { ConnectionMetrics(component: "control", factory: $0) }
		self.request = request
		self.request.stream = true
		self.request.keepAlive = true
		self.request.omitPeers = false
		self.request.compress = ""
	}

	/// The callback is synchronous because NIO can report a late DNS candidate's
	/// close failure after its cancelled async connection scope has returned.
	nonisolated func connectionAttempt(
		onCleanupError: (@Sendable (any Error) -> Void)? = nil
	) -> ControlConnectionAttempt {
		ControlConnectionAttempt(logger: logger, onCleanupError: onCleanupError)
	}

	/// Retain local state while disconnected; send it on the active HTTP/2 session
	/// when available. The next poll always includes the latest local state.
	package func update(
		endpoints: [Endpoint],
		preferredDERP: Int = 0,
		derpLatencies: [String: Double]? = nil
	) async throws(MapPollingError) {
		try await publish { request in
			request.endpoints = endpoints
			request.setDERP(preferred: preferredDERP, latencies: derpLatencies)
		}
	}

	/// Direct endpoint publication must preserve independent DERP measurements.
	package func updateEndpoints(_ endpoints: [Endpoint]) async throws(MapPollingError) {
		try await publish { request in
			request.endpoints = endpoints
		}
	}

	/// A measurement changes only DERP fields; endpoint discovery owns endpoints.
	package func updateDERP(
		preferredDERP: Int,
		latencies: [String: Double]
	) async throws(MapPollingError) {
		try await publish { request in
			request.setDERP(preferred: preferredDERP, latencies: latencies)
		}
	}

	/// Reports port mapping, as Go's `updateNetInfo` fills in `NetInfo`. The
	/// other network fields keep their owners' values.
	package func updatePortMapping(
		active: Bool,
		upnp: Bool?,
		pmp: Bool?,
		pcp: Bool?
	) async throws(MapPollingError) {
		try await publish { request in
			var host = request.hostInfo ?? HostInfo()
			var net = host.netInfo ?? NetInfo()
			net.havePortMap = active
			net.upnp = upnp
			net.pmp = pmp
			net.pcp = pcp
			host.netInfo = net
			request.hostInfo = host
		}
	}

	/// Reports the preferences control sees, as Go's `applyPrefsToHostinfoLocked`
	/// edits Hostinfo: the hostname, by which control renames the node in the
	/// netmap, and the selected exit node's stable ID, empty for none. Both are
	/// sent now on the active session and kept for later map requests and
	/// registrations, also when the caller is cancelled before they are sent.
	package func updatePreferences(
		hostname: String,
		exitNodeID: String
	) async throws(MapPollingError) {
		try await publishHostInfo { host in
			host.hostname = hostname
			host.exitNodeId = exitNodeID
		}
	}

	/// Reports the hash of the Tailscale Services this node hosts, as Go's
	/// `maybeUpdateHostinfoServicesHashLocked` sets `Hostinfo.ServicesHash`:
	/// sent now on the active session and kept for later registrations.
	/// Control then fetches the list with c2n `GET /vip-services`. A cancelled
	/// caller's hash is still kept for the next request, so a withdrawn Service
	/// never stays advertised past it.
	package func updateServicesHash(_ hash: String) async throws(MapPollingError) {
		try await publishHostInfo { $0.servicesHash = hash }
	}

	/// Keeps a change to the host information at once, before waiting for a turn,
	/// so neither cancellation nor a queued update can lose it; then sends the
	/// latest state in turn.
	private func publishHostInfo(_ change: (inout HostInfo) -> Void) async throws(MapPollingError) {
		var host = request.hostInfo ?? HostInfo()
		change(&host)
		request.hostInfo = host
		try await publish { _ in }
	}

	/// Reports the head of this node's lock, as Go's `SetTKAHead`; empty when it has
	/// none. Later map requests repeat it.
	package func updateTailnetLockHead(_ head: String) async throws(MapPollingError) {
		guard request.tkaHead != head else { return }
		try await publish { $0.tkaHead = head }
	}

	/// Sends one Tailnet Lock request on the active session.
	package func requestTailnetLock(
		path: String,
		body: [UInt8]
	) async throws(RegistrationError) -> [UInt8] {
		guard !Task.isCancelled else { throw .cancelled }
		guard let active else { throw .transport }
		return try await active.requestTailnetLock(path: path, body: body)
	}

	/// Host information for the next registration, so a reconnect keeps a renamed
	/// node's hostname and its latest network details.
	var registrationHostInfo: HostInfo? { request.hostInfo }

	/// Expires this node's key with control (Go's TryLogout), on the active
	/// session. Control then forgets the node; it does not end this lifecycle.
	package func logout() async throws(RegistrationError) {
		guard !Task.isCancelled else { throw .cancelled }
		guard let active else { throw .transport }
		try await active.logout()
	}

	/// Apply one local change in update-turn order, then send it when connected.
	private func publish(_ change: (inout MapRequest) -> Void) async throws(MapPollingError) {
		let turn = try await acquireUpdate()
		defer { releaseUpdate(turn) }
		guard !Task.isCancelled else { throw .cancelled }
		change(&request)
		try await sendUpdate()
	}

	private func sendUpdate() async throws(MapPollingError) {
		guard let active else { return }
		var update = request
		update.stream = false
		update.keepAlive = false
		update.omitPeers = true
		do {
			try await active.update(request: update)
		} catch .cancelled where Task.isCancelled {
			// The caller was cancelled; the shared session and its map poll stay up.
			throw .cancelled
		} catch {
			// This local handle cannot close a newer connection after actor reentrancy.
			await active.close()
			throw error
		}
	}

	/// Actor isolation alone does not serialize operations across an await.
	/// Each waiter owns one stream; cancelling it cannot release another caller's
	/// turn or allow a later update to overtake an in-flight HTTP/2 request.
	private func acquireUpdate() async throws(MapPollingError) -> UInt64 {
		guard !Task.isCancelled else { throw .cancelled }
		let id = nextUpdate
		nextUpdate += 1
		if updateOwner == nil {
			updateOwner = id
			return id
		}
		let (stream, continuation) = AsyncStream<Void>.makeStream(bufferingPolicy: .bufferingOldest(1))
		pendingUpdates[id] = continuation
		defer { pendingUpdates.removeValue(forKey: id)?.finish() }
		var iterator = stream.makeAsyncIterator()
		let signal: Void? = await iterator.next()
		guard signal != nil, !Task.isCancelled else {
			// A grant may race cancellation; only its actual owner may pass it on.
			if updateOwner == id { releaseUpdate(id) }
			throw .cancelled
		}
		return id
	}

	private func releaseUpdate(_ id: UInt64) {
		guard updateOwner == id else { return }
		updateOwner = nil
		while let next = pendingUpdates.keys.min() {
			let continuation = pendingUpdates.removeValue(forKey: next)!
			updateOwner = next
			let result = continuation.yield(())
			continuation.finish()
			if case .terminated = result {
				updateOwner = nil
			} else {
				return
			}
		}
	}

	/// Injectable connection boundary. The native adapter borrows private keys;
	/// this actor never stores them. `unixTime` is the wall time that key expiry
	/// compares against; by default it advances with `clock` from the current date.
	func run<C: Clock<Duration>, Session: ControlSessionTransport>(
		clock: C,
		unixTime: (@Sendable () -> Duration)? = nil,
		connect: @Sendable () async throws(RegistrationError) -> Session,
		onAuthorization: @escaping @Sendable (AuthResponse) async -> Void = { _ in },
		c2n: C2NRouter = .standard,
		onUpdate: @escaping @Sendable (ControlLifecycleUpdate) async -> Bool
	) async throws(ControlLifecycleError) {
		guard !started else { throw .alreadyStarted }
		started = true
		// One receiver, and so one expiry timer, for the whole run, as Go's backend
		// owns both: keys still expire while control is unreachable.
		let receiver = ControlLifecycleReceiver(
			unixTime: unixTime ?? Self.unixTime(following: clock),
			onUpdate: onUpdate
		)
		let (pings, pingContinuation) = AsyncStream<PingRequest>.makeStream()
		c2nPings = pingContinuation
		defer {
			pingContinuation.finish()
			c2nPings = nil
		}
		let failure: ControlLifecycleError? = await withTaskGroup(of: Void.self) { group in
			group.addTask { await receiver.runExpiry(clock: clock) }
			group.addTask { await self.answerC2N(pings, router: c2n, clock: clock) }
			defer { group.cancelAll() }
			do throws(ControlLifecycleError) {
				try await pollWithRetries(
					clock: clock,
					receiver: receiver,
					connect: connect,
					onAuthorization: onAuthorization
				)
				return nil
			} catch {
				return error
			}
		}
		if let failure { throw failure }
	}

	/// Connects, registers and polls until the consumer stops, retrying with backoff.
	private func pollWithRetries<C: Clock<Duration>, Session: ControlSessionTransport>(
		clock: C,
		receiver: ControlLifecycleReceiver,
		connect: @Sendable () async throws(RegistrationError) -> Session,
		onAuthorization: @escaping @Sendable (AuthResponse) async -> Void
	) async throws(ControlLifecycleError) {
		var failures = 0
		while true {
			guard !Task.isCancelled else { throw .cancelled }
			let attemptStart = metrics == nil ? nil : clock.now
			metrics?.attempts.increment()
			logger.debug("Connecting control session")
			var connection: Session?
			var polled = false
			var rateLimit: Duration?
			// A clean EOF ends the long poll that should have stayed open.
			var failure = MapPollingError.truncatedResponse
			do {
				let session = try await connect()
				connection = session
				guard !Task.isCancelled else { throw RegistrationError.cancelled }
				let authorization = ControlAuthorization()
				_ = try await authorization.run(
					{ followup throws(RegistrationError) in
						try await session.register(followup: followup)
					},
					onResponse: onAuthorization
				)
				guard !Task.isCancelled else { throw RegistrationError.cancelled }
				active = session
				metrics?.ready.increment()
				if let attemptStart { metrics?.setup.record(duration: attemptStart.duration(to: clock.now)) }
				logger.debug("Control session authorized")
				await receiver.beginSession()
				polled = true
				try await session.poll(request: request) { response, snapshot in
					// Go answers a ping on any message, keepalives included.
					if let ping = response.pingRequest { await self.receive(ping) }
					return await receiver.receive(response, snapshot)
				}
				active = nil
				await session.close()
				connection = nil
				guard !Task.isCancelled else { throw RegistrationError.cancelled }
				if await receiver.stopped { return }
				// A clean EOF still counts as a failure: the long poll should never end.
			} catch {
				active = nil
				if let connection { await connection.close() }
				if Task.isCancelled || error as? RegistrationError == .cancelled
					|| error as? MapPollingError == .cancelled
				{
					throw .cancelled
				}
				// A rejected registration or expired node key repeats on every retry.
				if let terminal = error as? RegistrationError, terminal.isTerminal {
					metrics?.failures.increment()
					logger.debug("Control registration rejected", metadata: ["failure": "\(terminal.label)"])
					throw .registration(terminal)
				}
				failure = .wrapping(error)
				rateLimit = Self.rateLimit(failure)
			}
			metrics?.failures.increment()
			// A complete map resets the backoff, as Go's map routine does.
			if polled, await receiver.delivered { failures = 0 }
			// A rate limit waits the server's delay without advancing the backoff (CL3).
			if rateLimit == nil { failures += 1 }
			let delay = rateLimit ?? retryDelay(failures)
			logger.debug(
				"Control session ended; retrying",
				metadata: ["failure": "\(failure)", "delay": "\(delay)"]
			)
			guard delay > .zero else { continue }
			do {
				try await clock.sleep(for: delay)
			} catch {
				throw .cancelled
			}
		}
	}

	/// Wall time advancing with `clock`, so a manual clock moves it too.
	private static func unixTime<C: Clock<Duration>>(following clock: C) -> @Sendable () -> Duration {
		let epoch = Duration.seconds(Date().timeIntervalSince1970)
		let start = clock.now
		return { epoch + start.duration(to: clock.now) }
	}

	private static func rateLimit(_ failure: MapPollingError) -> Duration? {
		switch failure {
		case .rateLimited(let delay), .connection(.rateLimited(let delay)): delay
		default: nil
		}
	}
}
