// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Control
package import ControlNative
import Dataplane
import Transport
package import TransportNative

/// One caller-owned runner measures snapshots. Map/network updates cancel and
/// join obsolete work before starting a replacement; generations prevent stale
/// results from being published after an actor suspension.
package actor NetworkCheckRuntime<C: Clock<Duration>> {
	let clock: C
	let control: ControlLifecycle
	let relay: DERPHomeSelection
	let configuration: DERPLatencyConfiguration
	let probe: DERPLatency.Probe
	private var map: DerpMap?
	private var network: NetworkState?
	private var wake: AsyncStream<Void>.Continuation?
	private var started = false
	private var ended = false
	private(set) var revision: UInt64 = 0
	/// The latest DERP latency measurement, fastest region first.
	package private(set) var latest: [RegionLatency]?
	private var nextWaiter: UInt64 = 0
	private var measurementWaiters: [UInt64: AsyncStream<Void>.Continuation] = [:]

	package init(
		clock: C,
		control: ControlLifecycle,
		relay: DERPHomeSelection,
		configuration: DERPLatencyConfiguration = .init(),
		probe: DERPLatency.Probe? = nil
	) {
		self.clock = clock
		self.control = control
		self.relay = relay
		self.configuration = configuration
		let contexts = HTTPSProbeContexts()
		self.probe =
			probe ?? { server, configuration in
				await HTTPSProbe.measure(server: server, configuration: configuration, clock: clock, contexts: contexts)
			}
	}

	package func apply(_ update: ControlLifecycleUpdate) {
		if update.replacesPrevious || update.response.derpMap != nil {
			updateMap(update.snapshot.derpMap)
		}
	}

	package func update(map: DerpMap) {
		updateMap(map)
	}

	/// An identical map is not a change: Go's `magicsock.setDERPMap` returns early
	/// on `reflect.DeepEqual`, where tailscale-rs re-measures every map (NC3).
	private func updateMap(_ map: DerpMap?) {
		guard self.map != map else { return }
		self.map = map
		invalidate()
	}

	package func networkChanged(_ state: NetworkState) {
		guard network != state else { return }
		network = state
		invalidate()
	}

	private func invalidate() {
		revision += 1
		wake?.finish()
	}

	/// The latest measurement, waiting for the first one. Nil once the runner
	/// has ended or the caller is cancelled.
	package func measurement() async -> [RegionLatency]? {
		while latest == nil, !ended, !Task.isCancelled {
			let id = nextWaiter
			nextWaiter += 1
			let (stream, continuation) = AsyncStream<Void>.makeStream()
			measurementWaiters[id] = continuation
			var iterator = stream.makeAsyncIterator()
			_ = await iterator.next()
			measurementWaiters.removeValue(forKey: id)?.finish()
		}
		return Task.isCancelled ? nil : latest
	}

	private func finishMeasurementWaiters() {
		for waiter in measurementWaiters.values { waiter.finish() }
		measurementWaiters.removeAll()
	}

	package func run(
		onMeasurement: @Sendable ([RegionLatency]) async -> Void = { _ in },
		onControlError: @Sendable (MapPollingError) async -> Void = { _ in }
	) async throws(NetworkCheckRuntimeError) {
		guard !started else { throw .alreadyStarted }
		started = true
		defer {
			wake?.finish()
			wake = nil
			ended = true
			finishMeasurementWaiters()
		}
		var measured: UInt64?
		var previous: [RegionLatency]?
		while !Task.isCancelled {
			let (stream, continuation) = AsyncStream<Void>.makeStream()
			wake = continuation
			let generation = revision
			guard let map, measured != generation else {
				var iterator = stream.makeAsyncIterator()
				_ = await iterator.next()
				continue
			}
			let clock = self.clock
			let configuration = self.configuration
			let probe = self.probe
			let result = await withTaskGroup(of: [RegionLatency]?.self) { group in
				group.addTask {
					await DERPLatency.measure(
						map: map,
						clock: clock,
						configuration: configuration,
						probe: probe
					)
				}
				group.addTask {
					var iterator = stream.makeAsyncIterator()
					_ = await iterator.next()
					return nil
				}
				defer { group.cancelAll() }
				return await group.next() ?? nil
			}
			guard !Task.isCancelled, generation == revision, let result else { continue }
			measured = generation
			latest = result
			finishMeasurementWaiters()
			guard previous != result else { continue }
			await relay.apply(result)
			guard !Task.isCancelled, generation == revision else { continue }
			let seconds = Dictionary(
				uniqueKeysWithValues: result.map {
					let parts = $0.latency.components
					return ($0.latencyMapKey, Double(parts.seconds) + Double(parts.attoseconds) / 1e18)
				}
			)
			do {
				try await control.updateDERP(preferredDERP: result.first?.id ?? 0, latencies: seconds)
			} catch {
				// Control retains local state and closes a failed connection. Its
				// existing reconnect loop replays the measurement on the next poll.
				await onControlError(error)
			}
			guard !Task.isCancelled else { break }
			previous = result
			await onMeasurement(result)
		}
		throw .cancelled
	}
}
