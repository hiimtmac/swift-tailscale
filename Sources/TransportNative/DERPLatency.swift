// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// The per-region and overall deadlines follow Go net/netcheck (NC2).
package import Control

package enum DERPLatency {
	package typealias Probe =
		@Sendable (DerpServer, HTTPSLatencyConfiguration) async -> ServerLatency?

	package static func measure<C: Clock<Duration>>(
		map: DerpMap,
		clock: C,
		configuration: DERPLatencyConfiguration = .init(),
		probe: @escaping Probe
	) async -> [RegionLatency] {
		guard !Task.isCancelled, configuration.https.sampleCount > 0,
			configuration.https.warmupCount >= 0
		else { return [] }
		let regions = map.regions.filter { !$0.value.noMeasureNoHome }
		guard !regions.isEmpty else { return [] }
		let ready = CompletedRegionMeasurements()
		let start = clock.now
		let minimum = start.advanced(by: configuration.minimumDuration)
		// NC2: Go's httpsProbeTimeout per region and ReportTimeout overall.
		let regionDeadline = start.advanced(by: configuration.probeTimeout)
		let overall = start.advanced(by: configuration.timeout)
		return await withTaskGroup(of: RegionMeasurementEvent.self) { group in
			for (id, region) in regions {
				group.addTask {
					let sample = await DERPLatency.firstSample(
						in: region,
						before: regionDeadline,
						clock: clock,
						configuration: configuration.https,
						probe: probe
					)
					if let sample, !Task.isCancelled {
						await ready.append(
							RegionLatency(latency: sample.latency, id: id, connectedRemote: sample.remote)
						)
					}
					return .region
				}
			}
			group.addTask { await DERPLatency.timer(until: minimum, clock: clock, event: .minimum) }
			group.addTask { await DERPLatency.timer(until: overall, clock: clock, event: .deadline) }
			var remaining = regions.count
			measuring: while !Task.isCancelled {
				if remaining == 0 { break }
				if clock.now >= minimum, await ready.count >= configuration.completeThreshold {
					break
				}
				guard let event = await group.next() else { break }
				switch event {
				case .region: remaining -= 1
				case .minimum: continue
				case .deadline:
					// Unanswered regions count as no answer; answered ones are kept.
					break measuring
				case .clockFailure:
					group.cancelAll()
					return []
				}
			}
			// Swift has no try_join_next. Children await publication before completing,
			// so sealing the snapshot includes all completed results without waiting
			// for a slow region's probe.
			let result = await ready.finish()
			group.cancelAll()
			return Task.isCancelled
				? []
				: result.sorted {
					$0.latency == $1.latency ? $0.id < $1.id : $0.latency < $1.latency
				}
		}
	}

	/// The region's first answering server in map order. Go's measureHTTPSLatency
	/// bounds a region by httpsProbeTimeout (NC2): at `deadline` the unfinished
	/// probe is cancelled, which closes its sockets, and the region has no answer.
	private static func firstSample<C: Clock<Duration>>(
		in region: DerpRegion,
		before deadline: C.Instant,
		clock: C,
		configuration: HTTPSLatencyConfiguration,
		probe: @escaping Probe
	) async -> ServerLatency? {
		await withTaskGroup(of: RegionProbeEvent.self) { group in
			group.addTask {
				for server in region.nodes {
					guard !Task.isCancelled else { break }
					guard !server.stunOnly,
						server.ipv4 != .disabled || server.ipv6 != .disabled
					else { continue }
					if let sample = await probe(server, configuration) { return .answered(sample) }
				}
				return .unanswered
			}
			group.addTask {
				do {
					try await clock.sleep(until: deadline, tolerance: .zero)
					return .unanswered
				} catch {
					// Cancelled, or a clock failure that the measurement's own timers report.
					return .timerUnavailable
				}
			}
			defer { group.cancelAll() }
			while let event = await group.next() {
				switch event {
				case .answered(let sample): return sample
				case .unanswered: return nil
				case .timerUnavailable: continue
				}
			}
			return nil
		}
	}

	private static func timer<C: Clock<Duration>>(
		until instant: C.Instant,
		clock: C,
		event: RegionMeasurementEvent
	) async -> RegionMeasurementEvent {
		do {
			try await clock.sleep(until: instant, tolerance: .zero)
			return event
		} catch {
			return .clockFailure
		}
	}
}

/// Shared across one task group. Sealing and snapshotting never suspend.
private actor CompletedRegionMeasurements {
	private var values: [RegionLatency] = []
	private var finished = false
	var count: Int { values.count }

	func append(_ value: RegionLatency) {
		if !finished { values.append(value) }
	}

	func finish() -> [RegionLatency] {
		finished = true
		return values
	}
}

private enum RegionMeasurementEvent: Sendable { case region, minimum, deadline, clockFailure }

private enum RegionProbeEvent: Sendable {
	case answered(ServerLatency)
	case unanswered
	case timerUnavailable
}
