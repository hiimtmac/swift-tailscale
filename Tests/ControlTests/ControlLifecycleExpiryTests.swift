// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Go v1.106.3 ipn/ipnlocal/local.go: `setControlClientStatusLocked` flags expired
// peers in each map and arms `nmExpiryTimer` 10 s after `nextPeerExpiry`;
// `handleNetmapExpiry` re-delivers the current map. Rewritten with a manual clock.
@testable import ControlNative
import Testing

@testable import Control

@Suite("ipn/ipnlocal netmap expiry timer", .timeLimit(.minutes(1)))
struct ControlLifecycleExpiryTests {
	static let base = Duration.seconds(1_700_000_000)

	@Test("A peer is flagged and re-delivered 10 s after its key expires, without a new map")
	func timerRedelivers() async throws {
		let clock = ControlManualClock()
		var response = try Self.map(peerExpiry: Self.base + .seconds(100))
		response.controlTime = try .unix(Self.base)
		let deliveries = try await Self.run(response, clock: clock) { updates in
			var iterator = updates.makeAsyncIterator()
			let first = try #require(await iterator.next())
			#expect(first.replacesPrevious)
			#expect(first.snapshot.peers[1]?.expired == false)
			// The held poll and the expiry timer.
			#expect(await clock.waitForSleepers(2))
			await clock.advance(by: .seconds(109))
			#expect(await clock.pendingSleepCount == 2, "The timer waits for Go's 10 s grace")
			await clock.advance(by: .seconds(1))
			let second = try #require(await iterator.next())
			#expect(!second.replacesPrevious)
			#expect(second.response.peers == nil, "A re-delivery carries no wire change")
			#expect(second.snapshot.peers[1]?.expired == true)
			#expect(second.snapshot.peers[1]?.key != first.snapshot.peers[1]?.key)
			return 2
		}
		#expect(deliveries == 2)
	}

	@Test("The timer still fires while control is unreachable between sessions")
	func timerOutlivesSession() async throws {
		let clock = ControlManualClock()
		var response = try Self.map(peerExpiry: Self.base + .seconds(100))
		response.controlTime = try .unix(Self.base)
		_ = try await Self.run(response, clock: clock, holdsPoll: false) { updates in
			var iterator = updates.makeAsyncIterator()
			let first = try #require(await iterator.next())
			#expect(first.snapshot.peers[1]?.expired == false)
			// The poll ended at once: the hour-long retry wait and the expiry timer.
			#expect(await clock.waitForSleepers(2))
			await clock.advance(by: .seconds(110))
			let second = try #require(await iterator.next())
			#expect(!second.replacesPrevious)
			#expect(second.snapshot.peers[1]?.expired == true)
			return 2
		}
	}

	@Test("Control's clock decides expiry: a peer expired on control's time is flagged at once")
	func controlClockSkew() async throws {
		let clock = ControlManualClock()
		// The local clock runs an hour behind control.
		var response = try Self.map(peerExpiry: Self.base + .seconds(100))
		response.controlTime = try .unix(Self.base + .seconds(3_600))
		_ = try await Self.run(response, clock: clock) { updates in
			var iterator = updates.makeAsyncIterator()
			let first = try #require(await iterator.next())
			#expect(first.snapshot.peers[1]?.expired == true)
			#expect(first.snapshot.peers[1]?.endpoints.isEmpty == true)
			// Nothing expires later, so only the held poll sleeps.
			#expect(await clock.waitForSleepers(1))
			return 1
		}
	}

	@Test("Keys that never expire arm no timer")
	func noExpiryNoTimer() async throws {
		let clock = ControlManualClock()
		var response = try Self.map(peerExpiry: nil)
		response.controlTime = try .unix(Self.base)
		_ = try await Self.run(response, clock: clock) { updates in
			var iterator = updates.makeAsyncIterator()
			let first = try #require(await iterator.next())
			#expect(first.snapshot.peers[1]?.expired == false)
			#expect(await clock.waitForSleepers(1))
			await clock.advance(by: .seconds(86_400 * 365))
			#expect(await clock.pendingSleepCount == 0, "Only the poll's own sleep completed")
			return 1
		}
	}

	@Test("A later map keeps the armed time when the next expiry is unchanged and re-arms when it moves")
	func laterMaps() async throws {
		let clock = ControlManualClock()
		let (updates, continuation) = AsyncStream<ControlLifecycleUpdate>.makeStream()
		let receiver = ControlLifecycleReceiver(
			unixTime: { Self.base + clock.now.offset },
			onUpdate: { update in
				continuation.yield(update)
				return true
			}
		)
		let first = try Self.map(peerExpiry: Self.base + .seconds(100))
		let moved = try Self.map(peerExpiry: Self.base + .seconds(200))
		var firstState = NetmapState()
		try firstState.apply(first, now: .now)
		var movedState = NetmapState()
		try movedState.apply(moved, now: .now)
		let unchanged = firstState.snapshot
		let later = movedState.snapshot
		try await withThrowingTaskGroup(of: Void.self) { group in
			group.addTask { await receiver.runExpiry(clock: clock) }
			defer { group.cancelAll() }
			var iterator = updates.makeAsyncIterator()
			_ = await receiver.receive(first, unchanged)
			_ = await iterator.next()
			#expect(await clock.waitForSleepers(1))
			await clock.advance(by: .seconds(50))
			// The same expiry: the armed timer is kept, so no new sleep is started.
			_ = await receiver.receive(MapResponse(), unchanged)
			_ = await iterator.next()
			#expect(await clock.pendingSleepCount == 1)
			await clock.advance(by: .seconds(60))
			let fired = try #require(await iterator.next())
			#expect(fired.snapshot.peers[1]?.expired == true, "Fired at 110 s, as first armed")
			// A moved expiry re-arms: nothing fires at the old time.
			_ = await receiver.receive(MapResponse(), later)
			_ = await iterator.next()
			#expect(await clock.waitForSleepers(1))
			await clock.advance(by: .seconds(99))
			#expect(await clock.pendingSleepCount == 1)
			await clock.advance(by: .seconds(1))
			let refired = try #require(await iterator.next())
			#expect(refired.response.peers == nil)
			#expect(refired.snapshot.peers[1]?.expired == true)
		}
	}

	private static func map(peerExpiry: Duration?) throws -> MapResponse {
		var response = MapResponse()
		response.node = Control::Node()
		var peer = try Control::Node.peer(1, "peer", peerExpiry)
		peer.endpoints = [try SocketAddressText("192.0.2.1:41641")]
		peer.homeDerp = 1
		response.peers = [peer]
		return response
	}

	/// Runs one held session with wall time `base + clock offset`; `check` reads
	/// the deliveries, then the lifecycle is cancelled.
	private static func run(
		_ response: MapResponse,
		clock: ControlManualClock,
		holdsPoll: Bool = true,
		check: @escaping @Sendable (AsyncStream<ControlLifecycleUpdate>) async throws -> Int
	) async throws -> Int {
		let (updates, continuation) = AsyncStream<ControlLifecycleUpdate>.makeStream()
		let lifecycle = ControlLifecycle(request: MapRequest(), retryDelay: { _ in .seconds(3_600) })
		let session = HeldMapSession(response: response, clock: clock, holdsPoll: holdsPoll)
		return try await withThrowingTaskGroup(of: Int?.self) { group in
			group.addTask {
				try? await lifecycle.run(
					clock: clock,
					unixTime: { base + clock.now.offset },
					connect: { () throws(RegistrationError) in session },
					onUpdate: { update in
						continuation.yield(update)
						return true
					}
				)
				return nil
			}
			group.addTask { try await check(updates) }
			defer { group.cancelAll() }
			while let result = try await group.next() {
				if let result { return result }
			}
			return 0
		}
	}
}

/// Delivers one map, then holds the long poll open on the manual clock, or
/// ends it as a lost connection does.
private actor HeldMapSession: ControlSessionTransport {
	let response: MapResponse
	let clock: ControlManualClock
	let holdsPoll: Bool

	init(
		response: MapResponse,
		clock: ControlManualClock,
		holdsPoll: Bool
	) {
		self.response = response
		self.clock = clock
		self.holdsPoll = holdsPoll
	}

	func register(followup: String?) -> RegisterResponse {
		var registered = RegisterResponse()
		registered.machineAuthorized = true
		return registered
	}

	func poll(
		request: MapRequest,
		onUpdate: @Sendable (MapResponse, NetmapSnapshot) async -> Bool
	) async throws(MapPollingError) {
		var state = NetmapState()
		try state.apply(response, now: .now)
		guard await onUpdate(response, state.snapshot), holdsPoll else { return }
		do { try await clock.sleep(for: .seconds(86_400)) } catch { throw .cancelled }
	}

	func update(request: MapRequest) {}

	func close() {}
}
