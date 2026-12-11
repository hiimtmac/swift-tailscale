// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Behavioral ports: tailscale-rs/crates/ts_runtime/src/task.rs at 0d41a6ff725c.
import Testing

@testable import Tailscale

@Suite("ts_runtime::task::test", .timeLimit(.minutes(1)))
struct NodeRuntimeReferenceTests {
	@Test("kill_stops_task")
	func stoppingProducer() async throws {
		let node = try TailscaleNode()
		let clock = NodeShutdownClock()
		let (stream, continuation) = AsyncStream<Int>.makeStream(bufferingPolicy: .bufferingOldest(1))
		try await withThrowingTaskGroup(of: Void.self) { group async throws(any Error) in
			group.addTask {
				try await node.run { _ throws(NodeError) in
					defer { continuation.finish() }
					while !Task.isCancelled {
						continuation.yield(1)
						do { try await clock.sleep(until: clock.now.advanced(by: .seconds(1))) } catch {
							// Shutdown cancels the producer's sleep; the run owner joins it.
							break
						}
					}
				}
			}
			var iterator = stream.makeAsyncIterator()
			for _ in 0..<5 {
				#expect(await iterator.next() == 1)
				#expect(await clock.waitForSleepers(1))
				await clock.advance(by: .seconds(1))
			}
			// Preserve Rust's final capacity-1 buffered message before stopping.
			#expect(await clock.waitForSleepers(1))
			await node.shutdown()
			#expect(await iterator.next() == 1)
			#expect(await iterator.next() == nil)
			#expect(await node.phase == .stopped)
			try await group.waitForAll()
		}
		#expect(await clock.pendingSleepCount == 0)
	}

	@Test("task_complete_stops_actor")
	func completedService() async throws {
		let node = try TailscaleNode()
		let release = NodeShutdownGate()
		await withTaskGroup(of: Void.self) { group in
			group.addTask {
				// A node service is long-lived. Its unexpected completion retains
				// the existing Swift serviceEnded error while still stopping the owner.
				await #expect(throws: NodeError.serviceEnded(.forwarding)) {
					try await node.run { _ throws(NodeError) in
						await release.wait()
						await release.completed()
					}
				}
			}
			while await release.waitingCount == 0 { await Task.yield() }
			#expect(await node.phase == .running)
			#expect(await release.completions == 0)
			await release.open()
		}
		#expect(await release.completions == 1)
		#expect(await node.phase == .stopped)
	}

	@Test("task_panic_stops_actor")
	func failedService() async throws {
		let node = try TailscaleNode()
		let release = NodeShutdownGate()
		let failure = NodeError.serviceFailed(.forwarding, "synthetic service failure")
		await withTaskGroup(of: Void.self) { group in
			group.addTask {
				// Swift traps terminate the process; a thrown service error is the
				// recoverable translation of Rust's actor-owned panic outcome.
				await #expect(throws: failure) {
					try await node.run { _ throws(NodeError) in
						await release.wait()
						throw failure
					}
				}
			}
			while await release.waitingCount == 0 { await Task.yield() }
			#expect(await node.phase == .running)
			await release.open()
		}
		#expect(await node.phase == .stopped)
		#expect(await node.state.failure == failure)
	}
}
