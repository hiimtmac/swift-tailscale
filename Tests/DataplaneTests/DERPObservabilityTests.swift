// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
@testable import DataplaneNative
import InMemoryLogging
import Logging
import MetricsTestKit
import Testing

@testable import Dataplane

@Suite("DERP lifecycle observability", .timeLimit(.minutes(1)))
struct DERPObservabilityTests {
	@Test("Failed generation and recovery count lifecycle events, not cancellation")
	func recovery() async throws {
		let clock = PeerManualClock()
		var logs = InMemoryLogHandler()
		logs.logLevel = .trace
		let metrics = TestMetrics()
		let relay = MultiDERP(
			clock: clock,
			logger: Logger(label: "test", factory: { _ in logs }),
			metrics: metrics
		)
		let fake = FakeDERP(failures: 6)
		let (failures, failed) = AsyncStream<MultiDERPError>.makeStream()
		await relay.update(map: DerpMap.relayMap([1]))
		await relay.selectHome(1)
		await withTaskGroup(of: Void.self) { group in
			defer { group.cancelAll() }
			group.addTask {
				try? await relay.run(
					connect: { work throws(MultiDERPError) in
						await clock.advance(by: .milliseconds(2))
						try await fake.connect(work)
					},
					onFailure: { _, error in failed.yield(error) }
				)
			}
			var errors = failures.makeAsyncIterator()
			#expect(await errors.next() == .retriesExhausted)
			await relay.update(map: DerpMap.relayMap([1]), replacement: true)
			var events = fake.events.makeAsyncIterator()
			#expect(await events.next() == "open:1")
		}
		#expect(try metrics.expectCounter("swift_tailscale.derp.connection.attempts").totalValue == 7)
		#expect(try metrics.expectCounter("swift_tailscale.derp.connection.ready").totalValue == 1)
		#expect(try metrics.expectCounter("swift_tailscale.derp.connection.failures").totalValue == 6)
		#expect(try metrics.expectCounter("swift_tailscale.derp.connection.exhausted").totalValue == 1)
		#expect(try metrics.expectTimer("swift_tailscale.derp.connection.setup").values == [2_000_000])
		#expect(
			logs.entries.filter { $0.level == .debug && $0.message == "DERP connection retries exhausted" }.count == 1
		)
		#expect(logs.entries.allSatisfy { $0.level <= .info })
	}
}
