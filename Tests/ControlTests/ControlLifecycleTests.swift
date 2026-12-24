// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

@testable import ControlNative
// Behavioral cases from ts_runtime::control_runner at b44db0da; no upstream unit tests exist.
import Synchronization
import Testing

@testable import Control

@Suite("Control reconnect lifecycle", .timeLimit(.minutes(1)))
struct ControlLifecycleTests {
	@Test(
		"EOF and transport failure reconnect, register again and replace downstream state",
		arguments: [false, true]
	)
	func reconnect(fail: Bool) async throws {
		let clock = ControlManualClock()
		let first = LifecycleTestSession(failure: fail ? .truncatedResponse : nil)
		let second = LifecycleTestSession(includePeer: false)
		let connections = LifecycleTestConnections([first, second])
		let consumer = LifecycleTestConsumer()
		let lifecycle = ControlLifecycle(request: MapRequest(), retryDelay: { _ in .zero })
		try await lifecycle.run(
			clock: clock,
			connect: { () throws(RegistrationError) in try await connections.next() },
			onUpdate: { update in
				await consumer.receive(update)
			}
		)
		#expect(await connections.count == 2)
		#expect(await first.registrations == 1)
		#expect(await second.registrations == 1)
		#expect(await first.closed)
		#expect(await second.closed)
		#expect(await consumer.replacements == [true, true])
		#expect(await consumer.peerCounts == [1, 0])
	}

	@Test("Rejected keys are terminal and publish authorization without polling")
	func rejected() async {
		let session = LifecycleTestSession(registrationError: .machineNotAuthorized(authURL: nil))
		let connections = LifecycleTestConnections([session])
		let lifecycle = ControlLifecycle(request: MapRequest(), retryDelay: { _ in .zero })
		let outcomes = LifecycleTestConsumer()
		await #expect(throws: ControlLifecycleError.registration(.machineNotAuthorized(authURL: nil))) {
			try await lifecycle.run(
				clock: ControlManualClock(),
				connect: { () throws(RegistrationError) in try await connections.next() },
				onAuthorization: { await outcomes.authorized($0) },
				onUpdate: { _ in
					Issue.record("Rejected registration must not publish maps")
					return false
				}
			)
		}
		#expect(await outcomes.authorization == [.keyRejected])
		#expect(await connections.count == 1)
		#expect(await session.closed)
	}

	@Test("Updates reuse the active session and latest endpoints survive reconnection")
	func updates() async throws {
		let first = LifecycleTestSession()
		let second = LifecycleTestSession(includePeer: false)
		let connections = LifecycleTestConnections([first, second])
		let lifecycle = ControlLifecycle(request: MapRequest(), retryDelay: { _ in .zero })
		let consumer = LifecycleTestConsumer()
		let endpoints = try [Endpoint(address: SocketAddressText("127.0.0.1:4242"))]
		try await lifecycle.run(
			clock: ControlManualClock(),
			connect: { () throws(RegistrationError) in try await connections.next() },
			onUpdate: {
				update in
				if await consumer.receive(update) {
					try? await lifecycle.update(endpoints: endpoints, preferredDERP: 999)
					return true
				}
				return false
			}
		)
		#expect(await first.updates.count == 1)
		let sent = try #require(await first.updates.first)
		#expect(sent.endpoints == endpoints, "Sent: \(sent.endpoints)")
		#expect(await first.updates.first?.stream == false)
		#expect(await first.updates.first?.omitPeers == true)
		let polled = try #require(await second.requests.first)
		#expect(polled.endpoints.count == 1)
		#expect(polled.endpoints.first?.address == endpoints[0].address)
		#expect(polled.endpoints.first?.type == endpoints[0].type)
		#expect(polled.endpoints == endpoints, "Received: \(polled.endpoints)")
		#expect(await second.requests.first?.hostInfo?.netInfo?.preferredDerp == 999)
	}

	@Test("A rename is sent at once and kept for later polls and registrations; logout uses the session")
	func renameAndLogout() async throws {
		let first = LifecycleTestSession()
		let second = LifecycleTestSession(includePeer: false)
		let connections = LifecycleTestConnections([first, second])
		var request = MapRequest()
		var host = HostInfo()
		host.hostname = "original"
		request.hostInfo = host
		let lifecycle = ControlLifecycle(request: request, retryDelay: { _ in .zero })
		let consumer = LifecycleTestConsumer()
		await #expect(throws: RegistrationError.transport) { try await lifecycle.logout() }
		try await lifecycle.run(
			clock: ControlManualClock(),
			connect: { () throws(RegistrationError) in try await connections.next() },
			onUpdate: { update in
				guard await consumer.receive(update) else { return false }
				try? await lifecycle.updatePreferences(hostname: "renamed", exitNodeID: "")
				try? await lifecycle.logout()
				return true
			}
		)
		#expect(await first.updates.first?.hostInfo?.hostname == "renamed")
		#expect(await first.updates.first?.omitPeers == true)
		#expect(await first.logouts == 1)
		#expect(await second.requests.first?.hostInfo?.hostname == "renamed")
		#expect(await lifecycle.registrationHostInfo?.hostname == "renamed")
	}

	@Test(
		"Measured DERP updates preserve endpoints and replay after success or failure",
		arguments: [false, true]
	)
	func derpMeasurement(fail: Bool) async throws {
		let first = LifecycleTestSession(updateError: fail ? .httpStatus(500) : nil)
		let second = LifecycleTestSession(includePeer: false)
		let connections = LifecycleTestConnections([first, second])
		var request = MapRequest()
		request.endpoints = try [Endpoint(address: SocketAddressText("127.0.0.1:4242"))]
		let lifecycle = ControlLifecycle(request: request, retryDelay: { _ in .zero })
		let consumer = LifecycleTestConsumer()
		try await lifecycle.run(
			clock: ControlManualClock(),
			connect: { () throws(RegistrationError) in try await connections.next() },
			onUpdate: { update in
				guard await consumer.receive(update) else { return false }
				do {
					try await lifecycle.updateDERP(preferredDERP: 2, latencies: ["2-v4": 0.012])
					#expect(!fail)
				} catch {
					#expect(fail && (error as? MapPollingError) == .httpStatus(500))
					#expect(await first.closed)
				}
				return true
			}
		)
		let sent = try #require(await first.updates.first)
		#expect(sent.endpoints == request.endpoints)
		#expect(sent.hostInfo?.netInfo?.preferredDerp == 2)
		#expect(sent.hostInfo?.netInfo?.derpLatency == ["2-v4": 0.012])
		#expect(!sent.stream && sent.omitPeers)
		let replayed = try #require(await second.requests.first)
		#expect(replayed.endpoints == request.endpoints)
		#expect(replayed.hostInfo?.netInfo?.preferredDerp == 2)
		#expect(replayed.hostInfo?.netInfo?.derpLatency == ["2-v4": 0.012])
	}

	@Test(
		"STUN endpoint-only updates preserve DERP fields and replay after success or failure",
		arguments: [false, true]
	)
	func stunEndpoints(fail: Bool) async throws {
		let first = LifecycleTestSession(updateError: fail ? .httpStatus(500) : nil)
		let second = LifecycleTestSession(includePeer: false)
		let connections = LifecycleTestConnections([first, second])
		let lifecycle = ControlLifecycle(request: MapRequest(), retryDelay: { _ in .zero })
		try await lifecycle.updateDERP(preferredDERP: 2, latencies: ["2-v4": 0.012])
		let endpoints = try [Endpoint(address: SocketAddressText("203.0.113.7:54321"), type: .stun)]
		let consumer = LifecycleTestConsumer()
		try await lifecycle.run(
			clock: ControlManualClock(),
			connect: { () throws(RegistrationError) in try await connections.next() },
			onUpdate: { update in
				guard await consumer.receive(update) else { return false }
				do {
					try await lifecycle.updateEndpoints(endpoints)
					#expect(!fail)
				} catch {
					#expect(fail && (error as? MapPollingError) == .httpStatus(500))
				}
				return true
			}
		)
		for request in try [
			#require(await first.updates.first), #require(await second.requests.first),
		] {
			#expect(request.endpoints == endpoints)
			#expect(request.hostInfo?.netInfo?.preferredDerp == 2)
			#expect(request.hostInfo?.netInfo?.derpLatency == ["2-v4": 0.012])
		}
		#expect(await first.updates.first?.omitPeers == true)
	}

	@Test("Port mapping reports keep other network fields and are replayed")
	func portMapping() async throws {
		let first = LifecycleTestSession(updateError: .httpStatus(500))
		let second = LifecycleTestSession(includePeer: false)
		let connections = LifecycleTestConnections([first, second])
		let lifecycle = ControlLifecycle(request: MapRequest(), retryDelay: { _ in .zero })
		let consumer = LifecycleTestConsumer()
		try await lifecycle.run(
			clock: ControlManualClock(),
			connect: { () throws(RegistrationError) in try await connections.next() },
			onUpdate: { update in
				guard await consumer.receive(update) else { return false }
				await #expect(throws: MapPollingError.httpStatus(500)) {
					try await lifecycle.update(endpoints: [], preferredDERP: 7)
				}
				await #expect(throws: MapPollingError.self) {
					try await lifecycle.updatePortMapping(active: true, upnp: false, pmp: true, pcp: nil)
				}
				return true
			}
		)
		let net = try #require(await second.requests.first?.hostInfo?.netInfo)
		#expect(net.preferredDerp == 7)
		#expect(net.havePortMap == true)
		#expect(net.upnp == false && net.pmp == true && net.pcp == nil)
	}

	@Test("Failed local updates close the old connection and replay current endpoints")
	func updateFailure() async throws {
		let first = LifecycleTestSession(updateError: .httpStatus(500))
		let second = LifecycleTestSession(includePeer: false)
		let connections = LifecycleTestConnections([first, second])
		let lifecycle = ControlLifecycle(request: MapRequest(), retryDelay: { _ in .zero })
		let consumer = LifecycleTestConsumer()
		let endpoints = try [Endpoint(address: SocketAddressText("127.0.0.1:4242"))]
		try await lifecycle.run(
			clock: ControlManualClock(),
			connect: { () throws(RegistrationError) in try await connections.next() },
			onUpdate: { update in
				guard await consumer.receive(update) else { return false }
				await #expect(throws: MapPollingError.httpStatus(500)) {
					try await lifecycle.update(endpoints: endpoints)
				}
				#expect(await first.closed)
				return true
			}
		)
		let request = try #require(await second.requests.first)
		#expect(request.endpoints == endpoints)
		#expect(await connections.count == 2)
	}

	@Test("Only the first complete update replaces state within a connection")
	func delta() async throws {
		let session = LifecycleTestSession(sendDelta: true)
		let connections = LifecycleTestConnections([session])
		let consumer = LifecycleTestConsumer()
		let lifecycle = ControlLifecycle(request: MapRequest(), retryDelay: { _ in .zero })
		try await lifecycle.run(
			clock: ControlManualClock(),
			connect: { () throws(RegistrationError) in try await connections.next() },
			onUpdate: { await consumer.receive($0) }
		)
		#expect(await consumer.replacements == [true, false])
		#expect(await consumer.peerCounts == [1, 1])
		#expect(await connections.count == 1)
		#expect(await session.closed)
	}

	@Test("Cancellation closes an active session without reconnecting")
	func cancellation() async {
		let clock = ControlManualClock()
		let session = LifecycleTestSession(clock: clock)
		let connections = LifecycleTestConnections([session])
		let lifecycle = ControlLifecycle(request: MapRequest(), retryDelay: { _ in .zero })
		await withTaskGroup(of: Void.self) { group in
			group.addTask {
				await #expect(throws: ControlLifecycleError.cancelled) {
					try await lifecycle.run(
						clock: clock,
						connect: { () throws(RegistrationError) in try await connections.next() },
						onUpdate: { _ in true }
					)
				}
			}
			#expect(await clock.waitForSleepers(1))
			group.cancelAll()
		}
		#expect(await connections.count == 1)
		#expect(await session.closed)
		#expect(await clock.pendingSleepCount == 0)
	}

	@Test("Consumer stop and duplicate runner do not reconnect")
	func stop() async throws {
		let session = LifecycleTestSession()
		let connections = LifecycleTestConnections([session])
		let lifecycle = ControlLifecycle(request: MapRequest(), retryDelay: { _ in .zero })
		try await lifecycle.run(
			clock: ControlManualClock(),
			connect: { () throws(RegistrationError) in try await connections.next() },
			onUpdate: {
				_ in false
			}
		)
		await #expect(throws: ControlLifecycleError.alreadyStarted) {
			try await lifecycle.run(
				clock: ControlManualClock(),
				connect: { () throws(RegistrationError) in try await connections.next() },
				onUpdate: {
					_ in false
				}
			)
		}
		#expect(await connections.count == 1)
		#expect(await session.closed)
	}

	@Test("Connection failures retry with Go's backoff until cancelled; a delivered map resets it")
	func backoff() async throws {
		let clock = ControlManualClock()
		let connections = LifecycleTestConnections(attempts: [nil, LifecycleTestSession(failure: .truncatedResponse)])
		let delays = LifecycleTestDelays()
		let lifecycle = ControlLifecycle(
			request: MapRequest(),
			retryDelay: { failures in
				delays.record(failures)
				return ControlBackoff.delay(afterFailures: failures, jitter: 0.5)
			}
		)
		await withTaskGroup(of: Void.self) { group in
			group.addTask {
				await #expect(throws: ControlLifecycleError.cancelled) {
					try await lifecycle.run(
						clock: clock,
						connect: { () throws(RegistrationError) in try await connections.next() },
						onUpdate: { _ in true }
					)
				}
			}
			for delay in [10, 10, 40] {
				#expect(await clock.waitForSleepers(1))
				await clock.advance(by: .milliseconds(delay))
			}
			#expect(await clock.waitForSleepers(1))
			group.cancelAll()
		}
		// The second attempt delivered a map before failing, so its failure counts as the first again.
		#expect(delays.values == [1, 1, 2, 3])
		#expect(await connections.count == 4)
	}

	@Test("A rate-limited registration waits the server's delay without advancing the backoff")
	func rateLimited() async throws {
		let clock = ControlManualClock()
		let connections = LifecycleTestConnections(attempts: [
			LifecycleTestSession(registrationError: .rateLimited(retryAfter: .seconds(7))), nil,
		])
		let delays = LifecycleTestDelays()
		let lifecycle = ControlLifecycle(
			request: MapRequest(),
			retryDelay: { failures in
				delays.record(failures)
				return ControlBackoff.delay(afterFailures: failures, jitter: 0.5)
			}
		)
		await withTaskGroup(of: Void.self) { group in
			group.addTask {
				await #expect(throws: ControlLifecycleError.cancelled) {
					try await lifecycle.run(
						clock: clock,
						connect: { () throws(RegistrationError) in try await connections.next() },
						onUpdate: { _ in true }
					)
				}
			}
			#expect(await clock.waitForSleepers(1))
			await clock.advance(by: .seconds(7))
			#expect(await clock.waitForSleepers(1))
			group.cancelAll()
		}
		// The second, ordinary failure is the first that counts toward the backoff.
		#expect(delays.values == [1])
		#expect(await connections.count == 2)
	}

	@Test("A cancelled scope never starts a connection")
	func preCancelled() async {
		let connections = LifecycleTestConnections([])
		let lifecycle = ControlLifecycle(request: MapRequest(), retryDelay: { _ in .zero })
		await withTaskGroup(of: Void.self) { group in
			group.cancelAll()
			group.addTask {
				await #expect(throws: ControlLifecycleError.cancelled) {
					try await lifecycle.run(
						clock: ControlManualClock(),
						connect: { () throws(RegistrationError) in try await connections.next() },
						onUpdate: { _ in false }
					)
				}
			}
		}
		#expect(await connections.count == 0)
	}

	@Test("Concurrent runners cannot replace the active connection")
	func concurrentRunner() async {
		let clock = ControlManualClock()
		let session = LifecycleTestSession(clock: clock)
		let connections = LifecycleTestConnections([session])
		let lifecycle = ControlLifecycle(request: MapRequest(), retryDelay: { _ in .zero })
		await withTaskGroup(of: Void.self) { group in
			group.addTask {
				await #expect(throws: ControlLifecycleError.cancelled) {
					try await lifecycle.run(
						clock: clock,
						connect: { () throws(RegistrationError) in try await connections.next() },
						onUpdate: { _ in true }
					)
				}
			}
			#expect(await clock.waitForSleepers(1))
			await #expect(throws: ControlLifecycleError.alreadyStarted) {
				try await lifecycle.run(
					clock: clock,
					connect: { () throws(RegistrationError) in try await connections.next() },
					onUpdate: { _ in false }
				)
			}
			group.cancelAll()
		}
		#expect(await connections.count == 1)
		#expect(await session.closed)
	}

	@Test("Interactive followup stays on its session and delivers both authorization outcomes")
	func interactive() async throws {
		let session = LifecycleTestSession(interactive: true)
		let connections = LifecycleTestConnections([session])
		let consumer = LifecycleTestConsumer()
		let lifecycle = ControlLifecycle(request: MapRequest(), retryDelay: { _ in .zero })
		try await lifecycle.run(
			clock: ControlManualClock(),
			connect: { () throws(RegistrationError) in try await connections.next() },
			onAuthorization: { await consumer.authorized($0) },
			onUpdate: { _ in false }
		)
		#expect(
			await consumer.authorization == [
				.interactiveAuthRequired("https://example.com/auth"), .authorized,
			]
		)
		#expect(await session.registrations == 2)
		#expect(await connections.count == 1)
		#expect(await session.closed)
	}

	@Test("Initial keepalives are withheld until a complete replacement map arrives")
	func keepalive() async throws {
		let session = LifecycleTestSession(initialKeepalive: true)
		let connections = LifecycleTestConnections([session])
		let lifecycle = ControlLifecycle(request: MapRequest(), retryDelay: { _ in .zero })
		try await lifecycle.run(
			clock: ControlManualClock(),
			connect: { () throws(RegistrationError) in try await connections.next() },
			onUpdate: {
				update in
				#expect(!update.response.keepAlive)
				#expect(update.replacesPrevious)
				#expect(update.snapshot.node != nil)
				return false
			}
		)
	}
}

actor LifecycleTestConsumer {
	var replacements: [Bool] = []
	var peerCounts: [Int] = []
	var authorization: [AuthResponse] = []

	func receive(_ update: ControlLifecycleUpdate) -> Bool {
		replacements.append(update.replacesPrevious)
		peerCounts.append(update.snapshot.peers.count)
		return replacements.count < 2
	}

	func authorized(_ response: AuthResponse) {
		authorization.append(response)
	}
}

actor LifecycleTestConnections {
	/// Nil entries are failed connection attempts; attempts after the list fail too.
	var sessions: [LifecycleTestSession?]
	var count = 0

	init(_ sessions: [LifecycleTestSession]) {
		self.sessions = sessions
	}

	init(attempts: [LifecycleTestSession?]) {
		sessions = attempts
	}

	func next() throws(RegistrationError) -> LifecycleTestSession {
		count += 1
		guard !sessions.isEmpty, let session = sessions.removeFirst() else { throw .transport }
		return session
	}
}

actor LifecycleTestSession: ControlSessionTransport {
	var registrations = 0
	var logouts = 0
	var requests: [MapRequest] = []
	var updates: [MapRequest] = []
	var closed = false
	let failure: MapPollingError?
	let registrationError: RegistrationError?
	let clock: ControlManualClock?
	let initialKeepalive: Bool
	let includePeer: Bool
	let interactive: Bool
	let updateError: MapPollingError?
	let sendDelta: Bool

	init(
		failure: MapPollingError? = nil,
		registrationError: RegistrationError? = nil,
		clock: ControlManualClock? = nil,
		initialKeepalive: Bool = false,
		includePeer: Bool = true,
		interactive: Bool = false,
		updateError: MapPollingError? = nil,
		sendDelta: Bool = false
	) {
		self.failure = failure
		self.registrationError = registrationError
		self.clock = clock
		self.updateError = updateError
		self.sendDelta = sendDelta
		self.interactive = interactive
		self.includePeer = includePeer
		self.initialKeepalive = initialKeepalive
	}

	func register(followup: String?) throws(RegistrationError) -> RegisterResponse {
		registrations += 1
		if let registrationError { throw registrationError }
		if interactive, followup == nil {
			throw .machineNotAuthorized(authURL: "https://example.com/auth")
		}
		if interactive { #expect(followup == "https://example.com/auth") }
		var response = RegisterResponse()
		response.machineAuthorized = true
		return response
	}

	func poll(
		request: MapRequest,
		onUpdate: @Sendable (MapResponse, NetmapSnapshot) async -> Bool
	) async throws(MapPollingError) {
		requests.append(request)
		if let clock {
			do { try await clock.sleep(for: .seconds(60)) } catch {
				throw .cancelled
			}
		}
		if initialKeepalive {
			var keepalive = MapResponse()
			keepalive.keepAlive = true
			guard await onUpdate(keepalive, NetmapSnapshot()) else { return }
		}
		var response = MapResponse()
		response.node = Node()
		var state = NetmapState()
		// The first connection has a peer. The replacement is empty, exercising
		// deletion of the last peer without changing Go's within-stream merge rule.
		response.peers = includePeer ? [Node()] : []
		try state.apply(response, now: .now)
		guard await onUpdate(response, state.snapshot) else { return }
		if sendDelta { _ = await onUpdate(MapResponse(), state.snapshot) }
		if let failure { throw failure }
	}

	func update(request: MapRequest) throws(MapPollingError) {
		updates.append(request)
		if let updateError { throw updateError }
	}

	func logout() {
		logouts += 1
	}

	func close() {
		closed = true
	}
}

private final class LifecycleTestDelays: Sendable {
	private let recorded = Mutex<[Int]>([])
	var values: [Int] { recorded.withLock { $0 } }
	func record(_ failures: Int) { recorded.withLock { $0.append(failures) } }
}
