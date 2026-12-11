// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import BART
// ts_runtime::multiderp::uniderp, with added normal-error recovery (D7/D8).
import Control
import ControlNative
import Dataplane
import Logging
import Metrics
import Transport

extension MultiDERP {
	func runRegion(
		_ id: Int,
		token: UInt64,
		connect: @escaping Connect,
		receive: @escaping Receive,
		failure: @escaping @Sendable (Int, MultiDERPError) async -> Void
	) async {
		while !Task.isCancelled, let region = regions[id], region.token == token {
			if region.phase == .failed {
				await waitForFailedRegion(id, token: token)
				continue
			}
			guard home == id || !region.outbound.isEmpty || region.retryRequired else {
				await waitForRegion(id, token: token)
				continue
			}
			let revision = region.revision
			regions[id]?.phase = .connecting
			regions[id]?.retryRequired = false
			let started = clock.now
			let deadline = started.advanced(by: setupTimeout)
			metrics?.attempts.increment()
			logger.debug("Connecting DERP region", metadata: ["region": .stringConvertible(id)])
			let signal = withRegion(id) { $0.outbound.attach() }!
			let work = DERPRegionWork(
				id: id,
				region: region.configuration.value,
				outbound: DERPOutboundBatches(
					signal: signal,
					take: { await self.takeOutbound(id, token: token, revision: revision) }
				),
				ready: { await self.ready(id, token: token, revision: revision, started: started) },
				bound: { await self.bound(id, token: token, revision: revision, local: $0) },
				activity: { await self.activity(id, token: token, revision: revision) },
				receiveBatch: { packets in
					// Deliver outside the manager so relay processing does not hold it.
					if let transport = await self.received(id, token: token, revision: revision) {
						await receive(transport, packets)
					}
				}
			)
			let outcome = await withTaskGroup(of: RegionOutcome.self) { group in
				group.addTask {
					do {
						try await connect(work)
						return .failed(.connection("DERP connection ended"))
					} catch {
						return .failed((error as? MultiDERPError) ?? .connection(String(describing: error)))
					}
				}
				group.addTask {
					await self.monitor(id, token: token, revision: revision, setupDeadline: deadline)
				}
				defer { group.cancelAll() }
				return await group.next()!
			}
			// Settle the hand-off of this region only, not of a replacement.
			if regions[id]?.token == token {
				if case .failed = outcome {
					regions[id]?.outbound.connectionEnded(failed: true)
				} else {
					regions[id]?.outbound.connectionEnded(failed: false)
				}
			}
			guard !Task.isCancelled, regions[id]?.token == token else { continue }
			guard current(id, token: token, revision: revision) else {
				regions[id]?.phase = .dormant
				continue
			}
			regions[id]?.phase = .dormant
			if case .failed(.clockFailed) = outcome {
				metrics?.failures.increment()
				logger.debug("DERP lifecycle clock failed")
				terminalFailure = .clockFailed
				changed()
				return
			}
			if case .failed = outcome {
				metrics?.failures.increment()
				logger.debug("DERP connection failed", metadata: ["region": .stringConvertible(id)])
				let now = clock.now
				// D7: at most five fast restarts; the count resets after five quiet seconds.
				if regions[id]!.lastRestart.duration(to: now) > .seconds(5) {
					regions[id]?.restarts = 0
				}
				if regions[id]!.restarts == 5 {
					metrics?.exhausted.increment()
					logger.debug(
						"DERP connection retries exhausted",
						metadata: ["region": .stringConvertible(id)]
					)
					regions[id]?.phase = .failed
					// Discard the exhausted generation's backlog; a replacement gets a
					// fresh queue, installed by update before its next connection.
					regions[id]?.outbound.finish()
					schedulePublish()
					await failure(id, .retriesExhausted)
				} else {
					regions[id]?.retryRequired = true
					regions[id]?.restarts += 1
					regions[id]?.lastRestart = now
				}
			}
		}
	}

	/// Every batch queued for the connection's writer, or nil once its
	/// generation is no longer current.
	func takeOutbound(
		_ id: Int,
		token: UInt64,
		revision: UInt64
	) -> [[DERPDatagram]]? {
		guard current(id, token: token, revision: revision) else { return nil }
		return withRegion(id) { $0.outbound.take() }
	}

	func bound(
		_ id: Int,
		token: UInt64,
		revision: UInt64,
		local: IPAddress?
	) {
		guard current(id, token: token, revision: revision) else { return }
		regions[id]?.localAddress = local
	}

	func current(
		_ id: Int,
		token: UInt64,
		revision: UInt64
	) -> Bool {
		guard !stopped, let generation = generations[id] else { return false }
		return generation.token == token && generation.revision == revision
	}

	func ready(
		_ id: Int,
		token: UInt64,
		revision: UInt64,
		started: C.Instant
	) {
		guard current(id, token: token, revision: revision), !Task.isCancelled else { return }
		if regions[id]?.phase == .connecting {
			metrics?.ready.increment()
			metrics?.setup.record(duration: started.duration(to: clock.now))
			logger.debug("DERP region connected", metadata: ["region": .stringConvertible(id)])
		}
		regions[id]?.phase = .connected
		regions[id]?.lastActivity = clock.now
		regions[id]?.wake?.finish()
	}

	func activity(
		_ id: Int,
		token: UInt64,
		revision: UInt64
	) {
		guard current(id, token: token, revision: revision), !Task.isCancelled else { return }
		// The monitor rechecks this timestamp when its existing timer fires.
		// Packet activity need not cancel/recreate timer tasks on every packet.
		withRegion(id) { $0.lastActivity = clock.now }
	}

	/// Records inbound activity and returns the transport to deliver on, or nil
	/// when the connection's generation is no longer current.
	func received(
		_ id: Int,
		token: UInt64,
		revision: UInt64
	) -> UnderlayTransportID? {
		guard current(id, token: token, revision: revision), !Task.isCancelled else { return nil }
		withRegion(id) { $0.lastActivity = clock.now }
		return generations[id]?.transport
	}

	/// Waits for a wake or `failedRegionRetry`, then re-arms the exhausted
	/// generation if nothing else replaced it first.
	func waitForFailedRegion(
		_ id: Int,
		token: UInt64
	) async {
		guard regions[id]?.token == token, !Task.isCancelled else { return }
		let (stream, wake) = AsyncStream<Void>.makeStream()
		regions[id]?.wake = wake
		let clock = self.clock
		let retry = clock.now.advanced(by: Self.failedRegionRetry)
		let expired = await withTaskGroup(of: Bool.self) { group in
			group.addTask {
				var iterator = stream.makeAsyncIterator()
				_ = await iterator.next()
				return false
			}
			group.addTask {
				do {
					try await clock.sleep(until: retry, tolerance: .zero)
					return true
				} catch {
					return false
				}
			}
			defer { group.cancelAll() }
			return await group.next()!
		}
		if expired, !Task.isCancelled { rearm(id, token: token) }
	}

	func waitForRegion(
		_ id: Int,
		token: UInt64
	) async {
		guard regions[id]?.token == token, !Task.isCancelled else { return }
		let (stream, wake) = AsyncStream<Void>.makeStream()
		regions[id]?.wake = wake
		var iterator = stream.makeAsyncIterator()
		_ = await iterator.next()
	}

	func monitor(
		_ id: Int,
		token: UInt64,
		revision: UInt64,
		setupDeadline: C.Instant
	)
		async -> RegionOutcome
	{
		while !Task.isCancelled, current(id, token: token, revision: revision) {
			let region = regions[id]!
			// Setup is bounded; a non-home connection idles out 10 s after its last activity.
			let deadline =
				region.phase == .connecting
				? setupDeadline
				: (home == id ? nil : region.lastActivity.advanced(by: .seconds(10)))
			if let deadline, deadline <= clock.now {
				return region.phase == .connecting ? .failed(.timedOut) : .idle
			}
			let (stream, wake) = AsyncStream<Void>.makeStream()
			regions[id]?.wake = wake
			let clock = self.clock
			let clockFailed = await withTaskGroup(of: Bool.self) { group in
				group.addTask {
					var iterator = stream.makeAsyncIterator()
					_ = await iterator.next()
					return false
				}
				if let deadline {
					group.addTask {
						do {
							try await clock.sleep(until: deadline, tolerance: .zero)
							return false
						} catch {
							return !Task.isCancelled
						}
					}
				}
				defer { group.cancelAll() }
				return await group.next()!
			}
			if clockFailed { return .failed(.clockFailed) }
		}
		return .changed
	}
}

extension MultiDERP {
	/// D15, after Go magicsock `maybeCloseDERPsOnRebind`: restart each region
	/// connection whose local address the host no longer has, instead of
	/// waiting for the read deadline. A restart is a revision change, not a
	/// failure, so it spends none of the region's retry budget. Go also pings
	/// the remaining connections; here the 120 s read deadline covers them.
	package func networkChanged(localAddresses: Set<IPAddress>) {
		// A new network may reach an exhausted region.
		for id in regions.keys.sorted() where regions[id]?.phase == .failed { rearm(id) }
		for id in regions.keys.sorted() {
			guard let local = regions[id]?.localAddress, !localAddresses.contains(local) else { continue }
			logger.debug("DERP local address gone; reconnecting", metadata: ["region": .stringConvertible(id)])
			regions[id]?.localAddress = nil
			regions[id]?.revision += 1
			generations[id]?.revision = regions[id]!.revision
			regions[id]?.wake?.finish()
		}
	}
}

enum RegionOutcome: Sendable {
	case idle, changed
	case failed(MultiDERPError)
}
