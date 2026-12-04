// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Behavior tests for ts_runtime::multiderp at b44db0da2dc2 (no upstream unit tests).
import AsyncAlgorithms
import BART
import Control
@testable import DataplaneNative
import Keys
import NIOCore
import Testing
import Transport

@testable import Dataplane

@Suite("Multi-region DERP lifecycle", .timeLimit(.minutes(1)))
struct MultiDERPTests {
	@Test("Home remains connected; peer regions open on demand and expire after ten idle seconds")
	func demandAndIdle() async throws {
		let clock = PeerManualClock()
		let relay = MultiDERP(clock: clock)
		let fake = FakeDERP()
		await relay.update(map: DerpMap.relayMap([1, 2]))
		await relay.selectHome(1)
		try await withThrowingTaskGroup(of: Void.self) { group in
			defer { group.cancelAll() }
			group.addTask {
				try? await relay.run(connect: { work throws(MultiDERPError) in try await fake.connect(work)
				})
			}
			var events = fake.events.makeAsyncIterator()
			#expect(await events.next() == "open:1")
			#expect(await fake.starts == [1: 1])
			let transport = try #require(await relay.transports[2])
			group.addTask { try await relay.send(DERPDatagram.relayPacket(7), via: transport) }
			#expect(await events.next() == "open:2")
			#expect(await events.next() == "sent:2:7")
			await clock.advance(by: .seconds(9))
			await fake.receive(DERPDatagram.relayPacket(8), region: 2)
			#expect(await events.next() == "received:2")
			await clock.advance(by: .seconds(9))
			#expect(await relay.phase(2) == .connected)
			await clock.advance(by: .seconds(1))
			#expect(await events.next() == "close:2")
			#expect(await relay.phase(1) == .connected)
			group.addTask { try await relay.send(DERPDatagram.relayPacket(9), via: transport) }
			#expect(await events.next() == "open:2")
			#expect(await events.next() == "sent:2:9")
		}
		#expect(await fake.active.isEmpty)
		#expect(await clock.pendingSleepCount == 0)
		#expect(await relay.transports.isEmpty)
	}

	@Test(
		"Changed configuration joins old work; identical control replacement preserves healthy sessions"
	)
	func replacementAndRemoval() async throws {
		let relay = MultiDERP(clock: PeerManualClock())
		let fake = FakeDERP()
		var map = DerpMap.relayMap([1])
		await relay.update(map: map)
		await relay.selectHome(1)
		await withTaskGroup(of: Void.self) { group in
			defer { group.cancelAll() }
			group.addTask {
				try? await relay.run(connect: { work throws(MultiDERPError) in try await fake.connect(work)
				})
			}
			var events = fake.events.makeAsyncIterator()
			#expect(await events.next() == "open:1")
			await relay.update(map: map, replacement: true)
			#expect(await fake.starts == [1: 1])
			map.regions[1]?.nodes[0].hostname = "changed.example"
			await relay.update(map: map)
			#expect(await events.next() == "close:1")
			#expect(await events.next() == "open:1")
			await relay.update(map: DerpMap())
			#expect(await events.next() == "close:1")
			#expect(await relay.transports.isEmpty)
			await relay.update(map: map)
			#expect(await events.next() == "open:1")
			#expect(await fake.starts == [1: 3])
		}
	}

	@Test("Ordinary setup failures exhaust six attempts; fresh control snapshot recovers")
	func retries() async throws {
		let relay = MultiDERP(clock: PeerManualClock())
		let fake = FakeDERP(failures: 6)
		let (failures, failed) = AsyncStream<MultiDERPError>.makeStream()
		await relay.update(map: DerpMap.relayMap([1]))
		await relay.selectHome(1)
		await withTaskGroup(of: Void.self) { group in
			defer { group.cancelAll() }
			group.addTask {
				try? await relay.run(
					connect: { work throws(MultiDERPError) in try await fake.connect(work) },
					onFailure: { _, error in failed.yield(error) }
				)
			}
			var errors = failures.makeAsyncIterator()
			#expect(await errors.next() == .retriesExhausted)
			#expect(await fake.starts == [1: 6])
			#expect(await relay.phase(1) == .failed)
			#expect(await relay.transports.isEmpty)
			await relay.update(map: DerpMap.relayMap([1]), replacement: true)
			var events = fake.events.makeAsyncIterator()
			#expect(await events.next() == "open:1")
			#expect(await fake.starts == [1: 7])
		}
	}

	@Test("An exhausted region retries as a fresh generation after 60 seconds or a network change")
	func exhaustedRegionRearms() async throws {
		let clock = PeerManualClock()
		let relay = MultiDERP(clock: clock)
		let fake = FakeDERP(failures: 12)
		let (failures, failed) = AsyncStream<MultiDERPError>.makeStream()
		await relay.update(map: DerpMap.relayMap([1]))
		await relay.selectHome(1)
		await withTaskGroup(of: Void.self) { group in
			defer { group.cancelAll() }
			group.addTask {
				try? await relay.run(
					connect: { work throws(MultiDERPError) in try await fake.connect(work) },
					onFailure: { _, error in failed.yield(error) }
				)
			}
			var errors = failures.makeAsyncIterator()
			#expect(await errors.next() == .retriesExhausted)
			#expect(await fake.starts == [1: 6])
			let exhausted = await relay.generations[1]?.transport
			// No retry before the minute is up; then six more attempts exhaust it again.
			var elapsed = 0
			while await fake.starts[1] == 6, elapsed < 120 {
				await clock.advance(by: .seconds(1))
				elapsed += 1
				for _ in 0..<20 { await Task.yield() }
			}
			// Never before the minute; the retry sleep registers asynchronously after
			// exhaustion, so allow a few manual-clock steps of slack above it.
			#expect(elapsed >= 60 && elapsed <= 65, "retried after \(elapsed) s")
			#expect(await errors.next() == .retriesExhausted)
			#expect(await fake.starts == [1: 12])
			#expect(await relay.generations[1]?.transport != exhausted)
			// A network change retries at once; the next connection succeeds.
			await relay.networkChanged(localAddresses: [])
			var events = fake.events.makeAsyncIterator()
			#expect(await events.next() == "open:1")
			#expect(await fake.starts == [1: 13])
			#expect(await relay.phase(1) == .connected)
		}
	}

	@Test("Receive failure restarts the home connection without requiring new control data")
	func receiveFailure() async {
		let relay = MultiDERP(clock: PeerManualClock())
		let fake = FakeDERP()
		await relay.update(map: DerpMap.relayMap([1]))
		await relay.selectHome(1)
		await withTaskGroup(of: Void.self) { group in
			defer { group.cancelAll() }
			group.addTask {
				try? await relay.run(connect: { work throws(MultiDERPError) in try await fake.connect(work)
				})
			}
			var events = fake.events.makeAsyncIterator()
			#expect(await events.next() == "open:1")
			await fake.fail(region: 1)
			#expect(await events.next() == "close:1")
			#expect(await events.next() == "open:1")
		}
	}
}

actor FakeDERP {
	enum Command: Sendable {
		case receive(DERPDatagram)
		case fail
	}
	nonisolated let events: AsyncStream<String>
	private let event: AsyncStream<String>.Continuation
	var starts: [Int: Int] = [:]
	var packets: [Int: [DERPDatagram]] = [:]
	var active: [Int: AsyncStream<Command>.Continuation] = [:]
	var failures: Int
	/// The local address each connection reports (D15).
	var localAddress: IPAddress?

	func setLocalAddress(_ address: IPAddress?) { localAddress = address }

	init(failures: Int = 0) {
		self.failures = failures
		(events, event) = AsyncStream<String>.makeStream()
	}

	func receive(
		_ packet: DERPDatagram,
		region: Int
	) {
		active[region]?.yield(.receive(packet))
	}

	func fail(region: Int) {
		active[region]?.yield(.fail)
	}

	func sent(
		_ packet: DERPDatagram,
		region: Int
	) {
		packets[region, default: []].append(packet)
		event.yield("sent:\(region):\(packet.payload.getInteger(at: 0, as: UInt8.self) ?? 0)")
	}

	func connect(_ work: DERPRegionWork) async throws(MultiDERPError) {
		starts[work.id, default: 0] += 1
		if failures > 0 {
			failures -= 1
			throw .connection("injected setup failure")
		}
		let (commands, command) = AsyncStream<Command>.makeStream()
		#expect(active[work.id] == nil)
		active[work.id] = command
		defer {
			active.removeValue(forKey: work.id)?.finish()
			event.yield("close:\(work.id)")
		}
		await work.ready()
		await work.bound(localAddress)
		event.yield("open:\(work.id)")
		do {
			try await withThrowingTaskGroup(of: Void.self) { group in
				defer { group.cancelAll() }
				group.addTask {
					for await batch in work.outbound {
						await work.activity()
						for packet in batch { await self.sent(packet, region: work.id) }
					}
				}
				for await command in commands {
					switch command {
					case .receive(let packet):
						await work.receive(packet)
						event.yield("received:\(work.id)")
					case .fail: throw MultiDERPError.connection("injected receive failure")
					}
				}
			}
		} catch {
			throw (error as? MultiDERPError) ?? .cancelled
		}
	}
}

extension MultiDERPTests {
	@Test("A network change restarts a connection whose local address is gone, without spending retries")
	func networkChangeRestarts() async throws {
		let relay = MultiDERP(clock: PeerManualClock())
		let fake = FakeDERP()
		let local = IPAddress.v4([192, 0, 2, 10])
		await fake.setLocalAddress(local)
		await relay.update(map: DerpMap.relayMap([1]))
		await relay.selectHome(1)
		await withTaskGroup(of: Void.self) { group in
			defer { group.cancelAll() }
			group.addTask {
				try? await relay.run(connect: { work throws(MultiDERPError) in try await fake.connect(work)
				})
			}
			var events = fake.events.makeAsyncIterator()
			#expect(await events.next() == "open:1")
			// The address is still present: nothing restarts.
			await relay.networkChanged(localAddresses: [local, IPAddress.v4([198, 51, 100, 1])])
			#expect(await fake.starts == [1: 1])
			await relay.networkChanged(localAddresses: [IPAddress.v4([198, 51, 100, 1])])
			#expect(await events.next() == "close:1")
			#expect(await events.next() == "open:1")
			#expect(await fake.starts == [1: 2])
			#expect(await relay.phase(1) == .connected)
			#expect(await relay.regions[1]?.restarts == 0)
		}
	}

	@Test("Home switching uses the old connection's last activity; empty selection retains home")
	func homeSwitch() async {
		let clock = PeerManualClock()
		let relay = MultiDERP(clock: clock)
		let fake = FakeDERP()
		await relay.update(map: DerpMap.relayMap([1, 2]))
		await relay.selectHome(1)
		await withTaskGroup(of: Void.self) { group in
			defer { group.cancelAll() }
			group.addTask {
				try? await relay.run(connect: { work throws(MultiDERPError) in try await fake.connect(work)
				})
			}
			var events = fake.events.makeAsyncIterator()
			#expect(await events.next() == "open:1")
			await clock.advance(by: .seconds(11))
			await relay.selectHome(nil)
			#expect(await relay.phase(1) == .connected)
			await relay.selectHome(2)
			let changes = await [events.next(), events.next()]
			#expect(Set(changes.compactMap { $0 }) == ["open:2", "close:1"])
		}
	}

	@Test(
		"Retry count resets only after more than five seconds since the last restart",
		arguments: [Duration.seconds(5), .seconds(5) + .nanoseconds(1)]
	)
	func retryWindow(gap: Duration) async {
		let clock = PeerManualClock()
		let relay = MultiDERP(clock: clock)
		let fake = FakeDERP()
		let (failures, failed) = AsyncStream<Void>.makeStream()
		await relay.update(map: DerpMap.relayMap([1]))
		await relay.selectHome(1)
		await withTaskGroup(of: Void.self) { group in
			defer { group.cancelAll() }
			group.addTask {
				try? await relay.run(
					connect: { work throws(MultiDERPError) in try await fake.connect(work) },
					onFailure: { _, _ in failed.yield(()) }
				)
			}
			var events = fake.events.makeAsyncIterator()
			#expect(await events.next() == "open:1")
			for _ in 0..<5 {
				await fake.fail(region: 1)
				#expect(await events.next() == "close:1")
				#expect(await events.next() == "open:1")
			}
			await clock.advance(by: gap)
			await fake.fail(region: 1)
			#expect(await events.next() == "close:1")
			if gap > .seconds(5) {
				#expect(await events.next() == "open:1")
				#expect(await fake.starts[1] == 7)
			} else {
				var failures = failures.makeAsyncIterator()
				#expect(await failures.next() != nil)
				#expect(await relay.phase(1) == .failed)
			}
		}
	}

	@Test("Setup timeout cancels and joins the old attempt before retrying")
	func timeout() async {
		let clock = PeerManualClock()
		let relay = MultiDERP(clock: clock)
		let fake = FakeDERP()
		let (events, event) = AsyncStream<String>.makeStream()
		let attempts = SetupAttempts()
		await relay.update(map: DerpMap.relayMap([1]))
		await relay.selectHome(1)
		await withTaskGroup(of: Void.self) { group in
			defer { group.cancelAll() }
			group.addTask {
				try? await relay.run(connect: { work throws(MultiDERPError) in
					if await attempts.first() {
						event.yield("started")
						let (pending, end) = AsyncStream<Void>.makeStream()
						defer {
							end.finish()
							event.yield("joined")
						}
						var iterator = pending.makeAsyncIterator()
						_ = await iterator.next()
						// Deliberately late callbacks from an obsolete attempt cannot win.
						await work.ready()
						await work.receive(DERPDatagram.relayPacket(99))
					} else {
						event.yield("replacement")
						try await fake.connect(work)
					}
				})
			}
			var iterator = events.makeAsyncIterator()
			#expect(await iterator.next() == "started")
			await clock.advance(by: .seconds(10))
			#expect(await iterator.next() == "joined")
			#expect(await iterator.next() == "replacement")
			var connected = fake.events.makeAsyncIterator()
			#expect(await connected.next() == "open:1")
		}
		#expect(await clock.pendingSleepCount == 0)
	}

	@Test("A queued packet wakes a dormant region; removal discards it and rejects the retired transport")
	func pendingProducer() async throws {
		let relay = MultiDERP(clock: PeerManualClock())
		await relay.update(map: DerpMap.relayMap([1]))
		let transport = try #require(await relay.transports[1])
		let (attempts, attempt) = AsyncStream<Bool>.makeStream()
		await withTaskGroup(of: Void.self) { group in
			defer { group.cancelAll() }
			group.addTask {
				try? await relay.run(connect: { work throws(MultiDERPError) in
					var batches = work.outbound.makeAsyncIterator()
					await attempt.yield(batches.next() != nil)
					let (stream, end) = AsyncStream<Void>.makeStream()
					defer { end.finish() }
					var iterator = stream.makeAsyncIterator()
					_ = await iterator.next()
				})
			}
			// Queuing never waits for the region to connect (D14).
			try? await relay.send(DERPDatagram.relayPacket(1), via: transport)
			var iterator = attempts.makeAsyncIterator()
			#expect(await iterator.next() == true)
			await relay.update(map: DerpMap())
			await #expect(throws: MultiDERPError.unknownTransport) {
				try await relay.send(DERPDatagram.relayPacket(1), via: transport)
			}
		}
	}

	@Test("A full backlog drops its oldest batch and keeps arrival order")
	func queueDropsOldest() {
		var backlog = DERPOutboundBacklog()
		var dropped = 0
		for index in 0..<(DERPOutboundBacklog.capacity + 3) where backlog.offer([.relayPacket(UInt8(index))]) {
			dropped += 1
		}
		#expect(dropped == 3)
		let taken = backlog.take().map { $0[0].payload.getInteger(at: 0, as: UInt8.self) ?? 0 }
		#expect(taken == (3..<UInt8(DERPOutboundBacklog.capacity + 3)).map { $0 })
		backlog.finish()
		#expect(backlog.isEmpty)
		let droppedAfterFinish = backlog.offer([.relayPacket(9)])
		#expect(!droppedAfterFinish)
		#expect(backlog.isEmpty)
	}

	@Test("A failed connection's hand-off returns first; a clean end keeps nothing to resend")
	func queueRestoresInFlight() {
		var backlog = DERPOutboundBacklog()
		_ = backlog.attach()
		backlog.offer([.relayPacket(1)])
		backlog.offer([.relayPacket(2)])
		let first = backlog.take()
		#expect(first.count == 2)
		backlog.offer([.relayPacket(3)])
		backlog.connectionEnded(failed: true)
		_ = backlog.attach()
		let order = backlog.take().map { $0[0].payload.getInteger(at: 0, as: UInt8.self) ?? 0 }
		#expect(order == [1, 2, 3])
		// An idle close or configuration change: the writer had written it.
		backlog.connectionEnded(failed: false)
		#expect(backlog.isEmpty)
	}

	@Test("Cancelling a waiting writer keeps the backlog usable for the next connection")
	func queueCancellation() async {
		let holder = BacklogHolder()
		let first = await holder.batches()
		let waiter = Task {
			var iterator = first.makeAsyncIterator()
			return await iterator.next()
		}
		await Task.yield()
		waiter.cancel()
		#expect(await waiter.value == nil)
		await holder.offer([.relayPacket(7)])
		var next = await holder.batches().makeAsyncIterator()
		#expect(await next.next()?.count == 1)
	}
}

/// Stands in for `MultiDERP`, which owns a region's backlog.
private actor BacklogHolder {
	private var backlog = DERPOutboundBacklog()

	func batches() -> DERPOutboundBatches {
		DERPOutboundBatches(signal: backlog.attach(), take: { await self.take() })
	}

	func offer(_ batch: [DERPDatagram]) {
		backlog.offer(batch)
	}

	private func take() -> [[DERPDatagram]] {
		backlog.take()
	}
}

private actor SetupAttempts {
	private var count = 0

	func first() -> Bool {
		count += 1
		return count == 1
	}
}

extension MultiDERPTests {
	@Test("A failed injected clock cancels all region work and clears published routes")
	func clockFailure() async {
		let relay = MultiDERP(clock: FailingDERPClock())
		let fake = FakeDERP()
		await relay.update(map: DerpMap.relayMap([1]))
		await relay.selectHome(1)
		await #expect(throws: MultiDERPError.clockFailed) {
			try await relay.run(connect: { work throws(MultiDERPError) in try await fake.connect(work) })
		}
		#expect(await fake.active.isEmpty)
		#expect(await relay.transports.isEmpty)
		await #expect(throws: MultiDERPError.alreadyStarted) {
			try await relay.run(connect: { _ throws(MultiDERPError) in })
		}
	}

	@Test("A send failure restarts its region; the replacement writes the failed batch, then the next")
	func sendFailure() async throws {
		let relay = MultiDERP(clock: PeerManualClock())
		let attempts = SetupAttempts()
		let fake = FakeDERP()
		await relay.update(map: DerpMap.relayMap([1]))
		await relay.selectHome(1)
		let transport = try #require(await relay.transports[1])
		try await withThrowingTaskGroup(of: Void.self) { group in
			defer { group.cancelAll() }
			group.addTask {
				try? await relay.run(connect: { work throws(MultiDERPError) in
					if await attempts.first() {
						await work.ready()
						var iterator = work.outbound.makeAsyncIterator()
						_ = await iterator.next()
						throw .connection("injected send failure")
					}
					try await fake.connect(work)
				})
			}
			try await relay.send(DERPDatagram.relayPacket(1), via: transport)
			var events = fake.events.makeAsyncIterator()
			#expect(await events.next() == "open:1")
			try await relay.send(DERPDatagram.relayPacket(2), via: transport)
			// The batch the failed writer had taken is written first.
			#expect(await events.next() == "sent:1:1")
			#expect(await events.next() == "sent:1:2")
		}
	}
}

private struct FailingDERPClock: Clock {
	var now: ContinuousClock.Instant { ContinuousClock().now }
	var minimumResolution: Duration { .nanoseconds(1) }

	func sleep(
		until deadline: ContinuousClock.Instant,
		tolerance: Duration?
	) throws(CancellationError) {
		throw CancellationError()
	}
}

extension MultiDERPTests {
	@Test(
		"Immediate remove/re-add joins the old region and rejects its retained callbacks and transport"
	)
	func retiredGeneration() async throws {
		let relay = MultiDERP(clock: PeerManualClock())
		let fake = FakeDERP()
		let retained = RetainedDERPWork()
		let map = DerpMap.relayMap([0, 1])
		await relay.update(map: map)
		#expect(await relay.transports[0] == nil)
		let oldTransport = try #require(await relay.transports[1])
		await relay.selectHome(1)
		await withTaskGroup(of: Void.self) { group in
			defer { group.cancelAll() }
			group.addTask {
				try? await relay.run(
					connect: { work throws(MultiDERPError) in
						await retained.remember(work)
						try await fake.connect(work)
					},
					onPacket: { _, _ in await retained.received() }
				)
			}
			var events = fake.events.makeAsyncIterator()
			#expect(await events.next() == "open:1")
			await relay.update(map: DerpMap())
			await relay.update(map: map)
			#expect(await events.next() == "close:1")
			#expect(await events.next() == "open:1")
			await retained.invokeOldCallbacks()
			#expect(await retained.packets == 0)
			#expect(await relay.transports[1] != oldTransport)
			await #expect(throws: MultiDERPError.unknownTransport) {
				try await relay.send(DERPDatagram.relayPacket(1), via: oldTransport)
			}
		}
	}
}

private actor RetainedDERPWork {
	var old: DERPRegionWork?
	var packets = 0

	func remember(_ work: DERPRegionWork) {
		if old == nil { old = work }
	}

	func received() {
		packets += 1
	}

	func invokeOldCallbacks() async {
		guard let work = old else { return }
		// This deliberately retained work captures the test's receive observer.
		// Release it after this one stale-callback probe to break that test-only cycle.
		old = nil
		await work.ready()
		await work.activity()
		await work.receive(DERPDatagram.relayPacket(99))
	}
}

extension MultiDERPTests {
	@Test("Sends after manager shutdown throw stopped; queued packets are discarded")
	func shutdownProducer() async throws {
		let relay = MultiDERP(clock: PeerManualClock())
		await relay.update(map: DerpMap.relayMap([1]))
		let transport = try #require(await relay.transports[1])
		let (started, start) = AsyncStream<Void>.makeStream()
		await withTaskGroup(of: Void.self) { scope in
			scope.addTask {
				try? await relay.run(connect: { _ throws(MultiDERPError) in
					start.yield(())
					let (pending, end) = AsyncStream<Void>.makeStream()
					defer { end.finish() }
					var iterator = pending.makeAsyncIterator()
					_ = await iterator.next()
				})
			}
			try? await relay.send(DERPDatagram.relayPacket(1), via: transport)
			var starting = started.makeAsyncIterator()
			#expect(await starting.next() != nil)
			scope.cancelAll()
		}
		await #expect(throws: MultiDERPError.stopped) {
			try await relay.send(DERPDatagram.relayPacket(1), via: transport)
		}
	}
}

extension DerpMap {
	static func relayMap(_ ids: [Int]) -> DerpMap {
		var map = DerpMap()
		for id in ids {
			var region = DerpRegion()
			region.id = id
			var server = DerpServer()
			server.hostname = "region\(id).example"
			region.nodes = [server]
			map.regions[id] = region
		}
		return map
	}
}

extension DERPDatagram {
	static func relayPacket(_ byte: UInt8) -> DERPDatagram {
		DERPDatagram(peer: NodePublicKey(bytes: .init(repeating: 1)), payload: ByteBuffer(bytes: [byte]))
	}
}
