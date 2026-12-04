// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

@testable import ControlNative
// ts_runtime::control_runner processes endpoint messages serially across network awaits.
import Testing

@testable import Control

@Suite("Control local update ordering", .timeLimit(.minutes(1)))
struct ControlLifecycleUpdateTests {
	@Test("Queued cancellation cannot let a later update overtake an active update")
	func orderedCancellation() async throws {
		let clock = ControlManualClock()
		let session = OrderedUpdateSession(clock: clock)
		let lifecycle = ControlLifecycle(request: MapRequest(), retryDelay: { _ in .zero })
		let first = try [Endpoint(address: SocketAddressText("127.0.0.1:4242"))]
		let cancelled = try [Endpoint(address: SocketAddressText("127.0.0.1:4243"))]
		let last = try [Endpoint(address: SocketAddressText("127.0.0.1:4244"))]
		try await withThrowingTaskGroup(of: Void.self) { runner in
			defer { runner.cancelAll() }
			runner.addTask {
				await #expect(throws: ControlLifecycleError.cancelled) {
					try await lifecycle.run(
						clock: clock,
						connect: { () throws(RegistrationError) in session },
						onUpdate: { _ in true }
					)
				}
			}
			#expect(await clock.waitForSleepers(1))
			try await withThrowingTaskGroup(of: Void.self) { updates in
				defer { updates.cancelAll() }
				updates.addTask { try await lifecycle.update(endpoints: first) }
				#expect(await clock.waitForSleepers(2))
				try await withThrowingTaskGroup(of: Void.self) { cancelledUpdate in
					cancelledUpdate.addTask {
						await #expect(throws: MapPollingError.cancelled) {
							try await lifecycle.update(endpoints: cancelled)
						}
					}
					try await waitForPending(lifecycle)
					cancelledUpdate.cancelAll()
				}
				#expect(await lifecycle.pendingUpdateCount == 0)
				updates.addTask { try await lifecycle.update(endpoints: last) }
				try await waitForPending(lifecycle)
				#expect(await session.ports == [4242])
				await clock.advance(by: .seconds(1))
				#expect(await clock.waitForSleepers(2))
				#expect(await session.ports == [4242, 4244])
				await clock.advance(by: .seconds(1))
				try await updates.waitForAll()
			}
			#expect(await lifecycle.pendingUpdateCount == 0)
			#expect(await lifecycle.request.endpoints == last)
			runner.cancelAll()
		}
		#expect(await session.closed)
		#expect(await clock.pendingSleepCount == 0)
	}

	private func waitForPending(_ lifecycle: ControlLifecycle) async throws {
		while await lifecycle.pendingUpdateCount != 1 {
			try Task.checkCancellation()
			await Task.yield()
		}
	}
}

private actor OrderedUpdateSession: ControlSessionTransport {
	let clock: ControlManualClock
	var ports: [UInt16] = []
	var closed = false

	init(clock: ControlManualClock) {
		self.clock = clock
	}

	func register(followup: String?) -> RegisterResponse {
		var response = RegisterResponse()
		response.machineAuthorized = true
		return response
	}

	func poll(
		request: MapRequest,
		onUpdate: @Sendable (MapResponse, NetmapSnapshot) async -> Bool
	) async throws(MapPollingError) {
		do { try await clock.sleep(for: .seconds(60)) } catch {
			throw .cancelled
		}
	}

	func update(request: MapRequest) async throws(MapPollingError) {
		ports.append(request.endpoints[0].address.port)
		do { try await clock.sleep(for: .seconds(1)) } catch {
			throw .cancelled
		}
	}

	func close() {
		closed = true
	}
}
