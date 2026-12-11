// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
import Testing
@testable import TransportNative

@testable import Transport

private actor NetworkSnapshots {
	var values: [NetworkState] = []

	func record(_ value: NetworkState) {
		values.append(value)
	}

	var latest: NetworkState? { values.last }
	var count: Int { values.count }
}

private struct ReplayNetworkSource: NetworkSnapshotSource {
	var states: [NetworkState]

	mutating func poll() throws(NetworkMonitorError) -> NetworkState? {
		states.isEmpty ? nil : states.removeFirst()
	}
}

@Suite("Host network monitoring — structured replay")
struct HostNetworkMonitorTests {
	@Test("Injected-clock polling publishes changed snapshots and cancellation ends ownership")
	func replay() async {
		let clock = NetworkManualClock()
		let snapshots = NetworkSnapshots()
		let id = InterfaceID(source: .replay, index: 7)
		let address = InterfaceAddress(.v4([10, 1, 2, 3]), prefixLength: 24)
		var state = NetworkState()
		state.apply(.interfaceUpsert(NetworkInterface(id: id, name: "test", up: true)))
		state.apply(.addressUpsert(id, address))
		let initial = state
		state.apply(.addressRemoved(id, address))
		let states = [initial, initial, state]
		await withTaskGroup(of: Void.self) { group in
			group.addTask {
				do {
					try await HostNetworkMonitor.run(
						source: ReplayNetworkSource(states: states),
						clock: clock
					) {
						await snapshots.record($0)
					}
				} catch {
					#expect((error as? NetworkMonitorError) == .cancelled)
				}
			}
			#expect(await clock.waitForSleepers(1))
			#expect(await snapshots.latest?.endpointCandidates.count == 1)
			await clock.advance(by: .milliseconds(50))
			#expect(await clock.waitForSleepers(1))
			#expect(await snapshots.count == 1)
			await clock.advance(by: .milliseconds(50))
			#expect(await clock.waitForSleepers(1))
			#expect(await snapshots.latest?.endpointCandidates.isEmpty == true)
			#expect(await snapshots.count == 2)
			group.cancelAll()
		}
		#expect(await clock.pendingSleepCount == 0)
	}

	@Test("Live platform initialization produces a complete snapshot")
	func initialSnapshot() async throws {
		try await withThrowingTaskGroup(of: NetworkState?.self) { group in
			group.addTask {
				var source = try NativeNetworkSource()
				let clock = ContinuousClock()
				while !Task.isCancelled {
					if let state = try source.poll() { return state }
					try await clock.sleep(for: .milliseconds(10))
				}
				return nil
			}
			group.addTask {
				try await ContinuousClock().sleep(for: .seconds(10))
				throw NetworkMonitorError.interruptedDump
			}
			defer { group.cancelAll() }
			let state = try #require(try await group.next()!)
			#if os(Linux)
				#expect(state.interfaces.values.contains { $0.name == "lo" })
			#endif
			#expect(!state.interfaces.isEmpty)
		}
	}
}

#if canImport(Darwin) || os(Linux)
	import Synchronization

	/// A connected socket pair as raw descriptors, each handed to one owner.
	private func socketPair(stream: Bool = false) throws(NetworkMonitorError) -> (Int32, Int32) {
		var one: Int32 = -1
		var two: Int32 = -1
		let status = NativeNetworkSystem.pair(&one, &two, stream: stream)
		guard status >= 0 else { throw .systemCall(operation: .open, code: -status) }
		return (one, two)
	}

	private func eventually(_ condition: () async -> Bool) async -> Bool {
		for _ in 0..<500 {
			if await condition() { return true }
			try? await ContinuousClock().sleep(for: .milliseconds(10))
		}
		return false
	}
#endif

#if canImport(Darwin)
	/// Distinct injected snapshots: the first call returns `initial`, later calls `changed`.
	private final class DarwinSnapshots: Sendable {
		let calls = Mutex(0)
		let initial: NetworkState
		let changed: NetworkState

		init() {
			let id = InterfaceID(source: .replay, index: 9)
			var state = NetworkState()
			state.apply(.interfaceUpsert(NetworkInterface(id: id, name: "test", up: true)))
			initial = state
			state.apply(.addressUpsert(id, InterfaceAddress(.v4([10, 9, 8, 7]), prefixLength: 24)))
			changed = state
		}

		func next() -> NetworkState {
			calls.withLock { count in
				count += 1
				return count == 1 ? initial : changed
			}
		}
	}

	@Suite("Host network monitoring — Darwin route-socket readiness")
	struct DarwinRouteSocketMonitorTests {
		@Test("Route messages publish after the debounce, bursts coalesce and cancellation ends ownership")
		func readiness() async throws {
			let (senderDescriptor, descriptor) = try socketPair()
			let sender = NativeNetworkSocket(owning: senderDescriptor)
			let clock = NetworkManualClock()
			let snapshots = NetworkSnapshots()
			let source = DarwinSnapshots()
			try await withThrowingTaskGroup(of: Void.self) { group in
				group.addTask {
					do {
						try await HostNetworkMonitor.runRouteSocket(
							NativeNetworkSocket(owning: descriptor),
							clock: clock,
							debounce: .milliseconds(50),
							snapshot: { source.next() }
						) { await snapshots.record($0) }
						Issue.record("the monitor only ends by throwing")
					} catch {
						#expect((error as? NetworkMonitorError) == .cancelled)
					}
				}
				#expect(await eventually { await snapshots.count == 1 })
				#expect(await snapshots.latest == source.initial)
				for _ in 0..<3 { try sender.sendTestMessage([2, 0].span) }
				#expect(await clock.waitForSleepers(1))
				#expect(await snapshots.count == 1)
				await clock.advance(by: .milliseconds(50))
				#expect(await eventually { await snapshots.count == 2 })
				#expect(await snapshots.latest == source.changed)
				// Messages that arrived inside the window coalesce into at most one more dump.
				if await eventually({ await clock.pendingSleepCount == 1 }) {
					await clock.advance(by: .milliseconds(50))
				}
				#expect(await eventually { source.calls.withLock { $0 } >= 2 })
				#expect(source.calls.withLock { $0 } <= 3)
				#expect(await snapshots.count == 2)
				group.cancelAll()
			}
		}

		@Test("A malformed route message ends monitoring with a typed error")
		func malformed() async throws {
			let (senderDescriptor, descriptor) = try socketPair()
			let sender = NativeNetworkSocket(owning: senderDescriptor)
			let snapshots = NetworkSnapshots()
			let source = DarwinSnapshots()
			try await withThrowingTaskGroup(of: NetworkMonitorError?.self) { group in
				group.addTask {
					do throws(NetworkMonitorError) {
						try await HostNetworkMonitor.runRouteSocket(
							NativeNetworkSocket(owning: descriptor),
							clock: ContinuousClock(),
							debounce: .milliseconds(50),
							snapshot: { source.next() }
						) { await snapshots.record($0) }
						return nil
					} catch {
						return error
					}
				}
				#expect(await eventually { await snapshots.count == 1 })
				// A declared length larger than the datagram.
				try sender.sendTestMessage([9, 0, 1].span)
				#expect(try await group.next()! == .malformedMessage)
			}
		}

		@Test("The native monitor publishes a live snapshot and cancellation closes it")
		func live() async throws {
			let snapshots = NetworkSnapshots()
			try await withThrowingTaskGroup(of: Void.self) { group in
				group.addTask {
					do {
						try await HostNetworkMonitor.run(clock: ContinuousClock()) { await snapshots.record($0) }
					} catch {
						#expect((error as? NetworkMonitorError) == .cancelled)
					}
				}
				#expect(await eventually { await snapshots.count >= 1 })
				#expect(await snapshots.latest?.interfaces.isEmpty == false)
				group.cancelAll()
			}
		}
	}
#endif

#if os(Linux)
	/// One scripted poll result: the snapshot, then whether input is still outstanding.
	private struct NetlinkStep: Sendable {
		var state: NetworkState?
		var needsPolling: Bool
	}

	/// Scripted netlink source; polls past the script return nothing and are settled.
	private struct ScriptedNetlinkSource: NetworkSnapshotSource {
		let count: PollCount
		var steps: [NetlinkStep]
		var needsPolling = true

		mutating func poll() throws(NetworkMonitorError) -> NetworkState? {
			count.polls.withLock { $0 += 1 }
			guard !steps.isEmpty else {
				needsPolling = false
				return nil
			}
			let step = steps.removeFirst()
			needsPolling = step.needsPolling
			return step.state
		}
	}

	private final class PollCount: Sendable {
		let polls = Mutex(0)
		var value: Int { polls.withLock { $0 } }
	}

	private func netlinkStates() -> (NetworkState, NetworkState) {
		let id = InterfaceID(source: .replay, index: 11)
		var state = NetworkState()
		state.apply(.interfaceUpsert(NetworkInterface(id: id, name: "test", up: true)))
		let initial = state
		state.apply(.addressUpsert(id, InterfaceAddress(.v4([10, 11, 12, 13]), prefixLength: 24)))
		return (initial, state)
	}

	@Suite("Host network monitoring — Linux netlink readiness")
	struct NetlinkReadinessMonitorTests {
		@Test("Dump replies are polled, an idle monitor sleeps on no timer, and a signal is debounced")
		func readiness() async throws {
			let (senderDescriptor, descriptor) = try socketPair()
			let sender = NativeNetworkSocket(owning: senderDescriptor)
			let clock = NetworkManualClock()
			let snapshots = NetworkSnapshots()
			let count = PollCount()
			let (initial, changed) = netlinkStates()
			let source = ScriptedNetlinkSource(
				count: count,
				steps: [
					NetlinkStep(state: nil, needsPolling: true),
					NetlinkStep(state: initial, needsPolling: false),
					NetlinkStep(state: changed, needsPolling: false),
				]
			)
			try await withThrowingTaskGroup(of: Void.self) { group in
				group.addTask {
					do {
						try await HostNetworkMonitor.runNetlink(
							source: source,
							signal: NativeNetworkSocket(owning: descriptor),
							reopenSignal: { () throws(NetworkMonitorError) in throw .unsupportedPlatform },
							clock: clock,
							interval: .milliseconds(50)
						) { await snapshots.record($0) }
						Issue.record("the monitor only ends by throwing")
					} catch {
						#expect((error as? NetworkMonitorError) == .cancelled)
					}
				}
				// The outstanding dump is polled on the interval.
				#expect(await clock.waitForSleepers(1))
				#expect(count.value == 1)
				await clock.advance(by: .milliseconds(50))
				#expect(await eventually { await snapshots.count == 1 })
				#expect(await snapshots.latest == initial)
				// Settled: no timer is pending while the monitor waits for a signal.
				try await ContinuousClock().sleep(for: .milliseconds(50))
				#expect(await clock.pendingSleepCount == 0)
				#expect(count.value == 2)
				for _ in 0..<3 { try sender.sendTestMessage([1].span) }
				#expect(await clock.waitForSleepers(1))
				#expect(count.value == 2)
				await clock.advance(by: .milliseconds(50))
				#expect(await eventually { await snapshots.count == 2 })
				#expect(await snapshots.latest == changed)
				// Signals inside the window coalesce into at most one more read.
				if await eventually({ await clock.pendingSleepCount == 1 }) {
					await clock.advance(by: .milliseconds(50))
				}
				#expect(await eventually { count.value >= 3 })
				#expect(count.value <= 4)
				#expect(await snapshots.count == 2)
				group.cancelAll()
			}
		}

		@Test("A lost signal triggers one more read and is reopened")
		func reopen() async throws {
			let (firstSenderDescriptor, firstDescriptor) = try socketPair(stream: true)
			let (secondSenderDescriptor, secondDescriptor) = try socketPair()
			let secondSender = NativeNetworkSocket(owning: secondSenderDescriptor)
			let clock = NetworkManualClock()
			let snapshots = NetworkSnapshots()
			let count = PollCount()
			let reopened = Mutex(0)
			let (initial, changed) = netlinkStates()
			let source = ScriptedNetlinkSource(
				count: count,
				steps: [
					NetlinkStep(state: initial, needsPolling: false),
					NetlinkStep(state: changed, needsPolling: false),
				]
			)
			try await withThrowingTaskGroup(of: Void.self) { group in
				group.addTask {
					do {
						try await HostNetworkMonitor.runNetlink(
							source: source,
							signal: NativeNetworkSocket(owning: firstDescriptor),
							reopenSignal: { () throws(NetworkMonitorError) in
								let calls = reopened.withLock { calls in
									calls += 1
									return calls
								}
								guard calls == 1 else { throw .unsupportedPlatform }
								return NativeNetworkSocket(owning: secondDescriptor)
							},
							clock: clock,
							interval: .milliseconds(50)
						) { await snapshots.record($0) }
						Issue.record("the monitor only ends by throwing")
					} catch {
						#expect((error as? NetworkMonitorError) == .cancelled)
					}
				}
				#expect(await eventually { await snapshots.count == 1 })
				// Closing the first signal's peer ends its channel.
				_ = NativeNetworkSocket(owning: firstSenderDescriptor)
				#expect(await eventually { reopened.withLock { $0 } == 1 })
				#expect(await eventually { await snapshots.count == 2 })
				#expect(await snapshots.latest == changed)
				#expect(count.value == 2)
				// The replacement signal drives the next read.
				try secondSender.sendTestMessage([1].span)
				#expect(await clock.waitForSleepers(1))
				await clock.advance(by: .milliseconds(50))
				#expect(await eventually { count.value == 3 })
				#expect(reopened.withLock { $0 } == 1)
				group.cancelAll()
			}
		}
	}
#endif
