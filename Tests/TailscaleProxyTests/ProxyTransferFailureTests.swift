// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Testing

@_spi(AdapterSupport) @testable import TailscaleProxy
// Selected Go v1.104.2 net/socks5 reset regressions. The mid-response case uses
// a deterministic fake backend in Go too; here the structured pump coordinator
// receives the same directional failures and a response larger than one chunk.
@Suite("tailscale.com/net/socks5 reset behavior", .timeLimit(.minutes(1)))
struct ProxyTransferFailureTests {
	enum Failure: Error { case read, write }

	@Test("TestTCPBackendReset: read failure cancels and joins the other direction")
	func reset() async throws(any Error) {
		let joined = Probe()
		let (blocked, signal) = AsyncStream<Void>.makeStream()
		defer { signal.finish() }
		do {
			try await ProxyTransfer(drainTimeout: .seconds(5)).run(clock: NetstackManualClock()) {
				var input = blocked.makeAsyncIterator()
				_ = await input.next()
				await joined.finish()
			} download: {
				throw Failure.read
			}
			Issue.record("Reset must propagate")
		} catch is Failure {
			#expect(await joined.finished)
		}
	}

	@Test("TestTCPBackendResetMidResponse: write failure drains the opposite reader")
	func resetMidResponse() async throws(any Error) {
		let received = Probe()
		let (failed, signal) = AsyncStream<Void>.makeStream(bufferingPolicy: .bufferingNewest(1))
		defer { signal.finish() }
		do {
			try await ProxyTransfer(drainTimeout: .seconds(5)).run(clock: NetstackManualClock()) {
				signal.yield(())
				throw ProxyPumpFailure.destination(Failure.write)
			} download: {
				var notification = failed.makeAsyncIterator()
				#expect(await notification.next() != nil)
				for _ in 0..<1024 {
					try Task.checkCancellation()
					await received.append(Array(repeating: UInt8(ascii: "r"), count: 16_384))
				}
				throw Failure.read
			}
			Issue.record("Write failure must propagate")
		} catch let error as ProxyPumpFailure {
			if case .destination(let cause) = error { #expect(cause is Failure) }
			#expect(await received.count == 16_777_216)
			#expect(await received.valid)
		}
	}

	@Test("A stalled error drain expires through the injected clock and joins")
	func boundedDrain() async throws(any Error) {
		let clock = NetstackManualClock()
		let joined = Probe()
		let (blocked, signal) = AsyncStream<Void>.makeStream()
		defer { signal.finish() }
		try await withThrowingTaskGroup(of: Void.self) { group in
			defer { group.cancelAll() }
			group.addTask {
				do {
					try await ProxyTransfer(drainTimeout: .seconds(5)).run(clock: clock) {
						throw ProxyPumpFailure.destination(Failure.write)
					} download: {
						var input = blocked.makeAsyncIterator()
						_ = await input.next()
						await joined.finish()
					}
					Issue.record("Write failure must propagate")
				} catch is ProxyPumpFailure {}
			}
			#expect(await clock.waitForSleepers(1))
			await clock.advance(by: .seconds(5))
			try await group.waitForAll()
			#expect(await joined.finished)
		}
	}

	private actor Probe {
		var finished = false
		var count = 0
		var valid = true

		func finish() {
			finished = true
		}

		func append(_ bytes: [UInt8]) {
			count += bytes.count
			valid = valid && bytes.allSatisfy { $0 == UInt8(ascii: "r") }
		}
	}
}
