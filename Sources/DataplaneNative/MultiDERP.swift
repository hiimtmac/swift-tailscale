// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import BART
// ts_runtime::multiderp at tailscale-rs 83331e53, with the D7/D8 recovery and removal
// fixes described in the DataplaneNative RelayRegions article.
package import Control
package import ControlNative
import Dataplane
package import Logging
package import Metrics
package import Transport

/// One caller-owned task group manages independently scoped region connections.
/// Region transports exist before dialing so a packet can wake a dormant region.
package actor MultiDERP<C: Clock<Duration>> {
	package typealias Connect = @Sendable (DERPRegionWork) async throws(MultiDERPError) -> Void
	/// Delivers the packets decoded from one relay read, in order.
	package typealias Receive = @Sendable (UnderlayTransportID, [DERPDatagram]) async -> Void
	let clock: C
	let setupTimeout: Duration
	let logger: Logger
	let metrics: ConnectionMetrics?
	let droppedBatches: Counter?
	var regions: [Int: Region] = [:]
	/// Each region's identity, kept beside `regions` for per-packet checks.
	/// `Region` is generic over the clock and is not specialized in the node, so
	/// reading a field through `regions[id]?` copied the whole value through its
	/// value witnesses: about 2% of relay CPU.
	var generations: [Int: RegionGeneration] = [:]
	var transportRegions: [UnderlayTransportID: Int] = [:]
	var home: Int?
	var nextToken: UInt64 = 0
	var nextTransport: UInt32
	var revision: UInt64 = 0
	var started = false
	var stopped = false
	var terminalFailure: MultiDERPError?
	var managerWake: AsyncStream<Void>.Continuation?
	var publishWake: AsyncStream<Void>.Continuation?
	var publishDeadline: C.Instant?

	struct RegionGeneration {
		let token: UInt64
		var revision: UInt64
		let transport: UnderlayTransportID
	}

	struct Region {
		var configuration: DERPRegionConfiguration
		let transport: UnderlayTransportID
		let token: UInt64
		var revision: UInt64 = 0
		/// One element per destination batch: a batch crosses the backlog and the
		/// connection writer once instead of once per packet.
		var outbound = DERPOutboundBacklog()
		var wake: AsyncStream<Void>.Continuation?
		var phase: DERPRegionPhase = .dormant
		var retryRequired = false
		var lastActivity: C.Instant
		var lastRestart: C.Instant
		var restarts = 0
		/// D15: the current connection's local address, when it reported one.
		var localAddress: IPAddress?
	}

	package init(
		clock: C,
		firstTransportID: UInt32 = 0,
		setupTimeout: Duration = .seconds(10),
		logger: Logger = .current,
		metrics: any MetricsFactory? = nil
	) {
		precondition(setupTimeout > .zero)
		self.clock = clock
		self.setupTimeout = setupTimeout
		self.logger = logger
		self.metrics = metrics.map { ConnectionMetrics(component: "derp", factory: $0) }
		droppedBatches = metrics.map { Counter(label: "swift_tailscale.derp.send.dropped", factory: $0) }
		nextTransport = firstTransportID
	}

	package var transports: [UInt32: UnderlayTransportID] {
		Dictionary(
			uniqueKeysWithValues: regions.compactMap { id, region in
				guard region.phase != .failed, let id = UInt32(exactly: id) else { return nil }
				return (id, region.transport)
			}
		)
	}

	package func phase(_ region: Int) -> DERPRegionPhase? {
		regions[region]?.phase
	}

	package func apply(_ update: ControlLifecycleUpdate) {
		if update.replacesPrevious || update.response.derpMap != nil {
			self.update(map: update.snapshot.derpMap ?? DerpMap(), replacement: update.replacesPrevious)
		}
	}

	package func update(
		map: DerpMap,
		replacement: Bool = false
	) {
		guard !stopped else { return }
		let oldTransports = transports
		for id in regions.keys where map.regions[id] == nil {
			var old = regions.removeValue(forKey: id)!
			generations.removeValue(forKey: id)
			old.wake?.finish()
			old.outbound.finish()
			transportRegions.removeValue(forKey: old.transport)
		}
		for id in map.regions.keys.sorted() where id > 0 && UInt32(exactly: id) != nil {
			let configuration = DERPRegionConfiguration(value: map.regions[id]!)
			if let old = regions[id], old.phase == .failed,
				replacement || old.configuration != configuration
			{
				retire(id)
			}
			if var region = regions[id] {
				if region.configuration != configuration {
					region.configuration = configuration
					region.revision += 1
					region.wake?.finish()
					regions[id] = region
					generations[id]?.revision = region.revision
				}
			} else {
				insertRegion(id, configuration: configuration)
			}
		}
		changed()
		if transports != oldTransports { schedulePublish() }
	}

	/// Ends a region's generation: wakes its runner, discards its backlog and
	/// withdraws its transport.
	private func retire(_ id: Int) {
		guard var old = regions.removeValue(forKey: id) else { return }
		old.wake?.finish()
		old.outbound.finish()
		transportRegions.removeValue(forKey: old.transport)
		generations.removeValue(forKey: id)
	}

	/// A fresh generation with its own token, transport ID and retry budget.
	private func insertRegion(_ id: Int, configuration: DERPRegionConfiguration) {
		regions[id] = Region(
			configuration: configuration,
			transport: UnderlayTransportID(nextTransport),
			token: nextToken,
			lastActivity: clock.now,
			lastRestart: clock.now
		)
		generations[id] = RegionGeneration(
			token: nextToken,
			revision: 0,
			transport: UnderlayTransportID(nextTransport)
		)
		transportRegions[UnderlayTransportID(nextTransport)] = id
		nextToken += 1
		nextTransport += 1
	}

	/// D7 re-arm: an exhausted region becomes a fresh generation,
	/// as a control replacement snapshot would make it. Go retries with
	/// backoff instead of giving up; this keeps D7's bounded fast restarts and
	/// adds one slow retry per `failedRegionRetry`, or one on a network change.
	func rearm(_ id: Int, token: UInt64? = nil) {
		guard let old = regions[id], old.phase == .failed, token == nil || old.token == token else { return }
		logger.debug("Retrying exhausted DERP region", metadata: ["region": .stringConvertible(id)])
		let configuration = old.configuration
		retire(id)
		insertRegion(id, configuration: configuration)
		changed()
		schedulePublish()
	}

	/// How long an exhausted region waits before a fresh generation retries it.
	static var failedRegionRetry: Duration { .seconds(60) }

	package func selectHome(_ id: Int?) {
		guard !stopped, let id, id != home else { return }
		let previous = home
		home = id
		if let previous { regions[previous]?.wake?.finish() }
		regions[id]?.wake?.finish()
	}

	/// Queues a packet on the region's bounded send queue without waiting.
	/// Acceptance is not remote delivery assurance.
	package func send(
		_ packet: DERPDatagram,
		via transport: UnderlayTransportID
	) async throws(MultiDERPError) {
		try await send(contentsOf: [packet], via: transport)
	}

	/// Queues an ordered batch for one relay transport without waiting for the
	/// region to connect or its writer to take it (D14). A full queue drops its
	/// oldest batch. A region that exhausted its retries throws `retriesExhausted`.
	/// Specialized for the production clock: the generic body looked up `Region`'s
	/// metadata on every batch, about 4% of `sync.derpSend1x1024`.
	@specialized(where C == ContinuousClock)
	package func send(
		contentsOf packets: [DERPDatagram],
		via transport: UnderlayTransportID
	) async throws(MultiDERPError) {
		guard !packets.isEmpty else { return }
		guard !stopped else { throw .stopped }
		guard !Task.isCancelled else { throw .cancelled }
		guard let id = transportRegions[transport] else { throw .unknownTransport }
		let accepted = withRegion(id) { region -> Bool in
			guard region.phase != .failed else { return false }
			// Outbound activity is recorded here, where the batch is already on the
			// actor, rather than by a second actor hop from the connection writer.
			region.lastActivity = clock.now
			if region.outbound.offer(packets) { droppedBatches?.increment() }
			if region.phase == .dormant { region.wake?.finish() }
			return true
		}
		guard let accepted else { throw .unknownTransport }
		guard accepted else { throw .retriesExhausted }
	}

	/// Accesses a region in place. Dictionary's optional subscript copies the
	/// clock-generic `Region` through its value witnesses even when modifying, a
	/// measurable per-packet cost on relay paths.
	func withRegion<R>(
		_ id: Int,
		_ body: (inout Region) -> R
	) -> R? {
		guard let index = regions.index(forKey: id) else { return nil }
		return body(&regions.values[index])
	}

	package func run(
		home selection: DERPHomeSelection? = nil,
		connect: @escaping Connect,
		onTransports: @escaping @Sendable ([UInt32: UnderlayTransportID]) async -> Void = { _ in },
		onPacket: @escaping Receive = { _, _ in },
		onFailure: @escaping @Sendable (Int, MultiDERPError) async -> Void = { _, _ in }
	) async throws(MultiDERPError) {
		guard !started else { throw .alreadyStarted }
		started = true
		await withTaskGroup(of: ManagerEvent.self) { group in
			if let selection {
				group.addTask {
					await selection.observe { updates in
						for await id in updates { await self.selectHome(id) }
					}
					return .observerEnded
				}
			}
			group.addTask {
				await self.publish(onTransports) ? .clockFailed : .observerEnded
			}
			var running: [Int: UInt64] = [:]
			var watching = false
			while !Task.isCancelled, terminalFailure == nil {
				for (id, region) in regions where running[id] == nil {
					running[id] = region.token
					group.addTask {
						await self.runRegion(
							id,
							token: region.token,
							connect: connect,
							receive: onPacket,
							failure: onFailure
						)
						return .regionEnded(id, region.token)
					}
				}
				if !watching {
					let observed = revision
					group.addTask {
						await self.waitForChange(observed)
						return .changed
					}
					watching = true
				}
				guard let event = await group.next() else { break }
				switch event {
				case .changed: watching = false
				case .regionEnded(let id, let token):
					if running[id] == token { running.removeValue(forKey: id) }
				case .observerEnded: break
				case .clockFailed: terminalFailure = .clockFailed
				}
			}
			stopped = true
			for index in regions.indices {
				regions.values[index].wake?.finish()
				regions.values[index].outbound.finish()
			}
			managerWake?.finish()
			publishWake?.finish()
			group.cancelAll()
		}
		regions.removeAll()
		generations.removeAll()
		transportRegions.removeAll()
		await onTransports([:])
		throw terminalFailure ?? .cancelled
	}

	func changed() {
		revision += 1
		managerWake?.finish()
	}

	func waitForChange(_ observed: UInt64) async {
		guard observed == revision, !Task.isCancelled else { return }
		let (stream, wake) = AsyncStream<Void>.makeStream()
		managerWake = wake
		var iterator = stream.makeAsyncIterator()
		_ = await iterator.next()
	}

	func schedulePublish() {
		if publishDeadline == nil { publishDeadline = clock.now.advanced(by: .milliseconds(25)) }
		publishWake?.finish()
	}

	func publish(_ consume: @Sendable ([UInt32: UnderlayTransportID]) async -> Void) async -> Bool {
		while !Task.isCancelled {
			if let deadline = publishDeadline {
				do { try await clock.sleep(until: deadline, tolerance: .zero) } catch {
					return !Task.isCancelled
				}
				guard !Task.isCancelled else { return false }
				publishDeadline = nil
				await consume(transports)
			} else {
				let (stream, wake) = AsyncStream<Void>.makeStream()
				publishWake = wake
				var iterator = stream.makeAsyncIterator()
				_ = await iterator.next()
			}
		}
		return false
	}
}

private enum ManagerEvent: Sendable {
	case changed
	case regionEnded(Int, UInt64)
	case observerEnded, clockFailed
}
