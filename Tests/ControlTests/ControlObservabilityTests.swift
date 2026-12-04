// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

@testable import ControlNative
import InMemoryLogging
import Logging
import MetricsTestKit
import Testing

@testable import Control

@Suite("Control lifecycle observability")
struct ControlObservabilityTests {
	@Test("Cancellation closes a connected session without counting a failure")
	func cancellation() async throws {
		let clock = ControlManualClock()
		let session = LifecycleTestSession(clock: clock)
		let metrics = TestMetrics()
		let lifecycle = ControlLifecycle(request: MapRequest(), metrics: metrics, retryDelay: { _ in .zero })
		await withTaskGroup(of: Void.self) { group in
			group.addTask {
				await #expect(throws: ControlLifecycleError.cancelled) {
					try await lifecycle.run(
						clock: clock,
						connect: { () throws(RegistrationError) in session },
						onUpdate: { _ in true }
					)
				}
			}
			#expect(await clock.waitForSleepers(1))
			group.cancelAll()
		}
		#expect(try metrics.expectCounter("swift_tailscale.control.connection.ready").totalValue == 1)
		#expect(try metrics.expectCounter("swift_tailscale.control.connection.failures").totalValue == 0)
		#expect(await session.closed)
	}

	@Test("Reconnect metrics use injected time and logs omit authorization data")
	func reconnect() async throws {
		let clock = ControlManualClock()
		let sessions = LifecycleTestConnections([
			LifecycleTestSession(interactive: true), LifecycleTestSession(includePeer: false),
		])
		let consumer = LifecycleTestConsumer()
		var logs = InMemoryLogHandler()
		logs.logLevel = .trace
		let metrics = TestMetrics()
		let lifecycle = ControlLifecycle(
			request: MapRequest(),
			logger: Logger(label: "test", factory: { _ in logs }),
			metrics: metrics,
			retryDelay: { _ in .zero }
		)
		try await lifecycle.run(
			clock: clock,
			connect: { () throws(RegistrationError) in
				await clock.advance(by: .milliseconds(12))
				return try await sessions.next()
			},
			onUpdate: { await consumer.receive($0) }
		)
		#expect(try metrics.expectCounter("swift_tailscale.control.connection.attempts").totalValue == 2)
		#expect(try metrics.expectCounter("swift_tailscale.control.connection.ready").totalValue == 2)
		#expect(try metrics.expectCounter("swift_tailscale.control.connection.failures").totalValue == 1)
		#expect(
			try metrics.expectTimer("swift_tailscale.control.connection.setup").values == [12_000_000, 12_000_000]
		)
		#expect(logs.entries.filter { $0.message == "Control session authorized" }.count == 2)
		#expect(!String(describing: logs.entries).contains("https://example.com/auth"))
	}

	@Test("Failed attempts back off, count failures and log the failure kind")
	func failures() async throws {
		let metrics = TestMetrics()
		var logs = InMemoryLogHandler()
		logs.logLevel = .trace
		let clock = ControlManualClock()
		let connections = LifecycleTestConnections([])
		let lifecycle = ControlLifecycle(
			request: MapRequest(),
			logger: Logger(label: "test", factory: { _ in logs }),
			metrics: metrics,
			retryDelay: { ControlBackoff.delay(afterFailures: $0, jitter: 0.5) }
		)
		await withTaskGroup(of: Void.self) { group in
			group.addTask {
				await #expect(throws: ControlLifecycleError.cancelled) {
					try await lifecycle.run(
						clock: clock,
						connect: { () throws(RegistrationError) in try await connections.next() },
						onUpdate: { _ in false }
					)
				}
			}
			for delay in [10, 40, 90] {
				#expect(await clock.waitForSleepers(1))
				await clock.advance(by: .milliseconds(delay))
			}
			#expect(await clock.waitForSleepers(1))
			group.cancelAll()
		}
		#expect(await connections.count == 4)
		#expect(try metrics.expectCounter("swift_tailscale.control.connection.attempts").totalValue == 4)
		#expect(try metrics.expectCounter("swift_tailscale.control.connection.failures").totalValue == 4)
		#expect(try metrics.expectTimer("swift_tailscale.control.connection.setup").values.isEmpty)
		let retries = logs.entries.filter { $0.level == .debug && $0.message == "Control session ended; retrying" }
		#expect(retries.count == 4)
		#expect(retries.allSatisfy { $0.metadata["failure"] != nil })
		#expect(logs.entries.allSatisfy { $0.level <= .info })
	}
}
