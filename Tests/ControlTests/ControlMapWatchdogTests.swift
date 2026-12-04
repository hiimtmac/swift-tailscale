// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

@testable import ControlNative
// Behavior: tailscale.com v1.104.5 control/controlclient/direct.go (watchdogTimeout).
import NIOCore
import NIOEmbedded
import Testing

@testable import Control

@Suite("Control map long-poll watchdog", .timeLimit(.minutes(1)))
struct ControlMapWatchdogTests {
	@Test("A silent poll is closed 120 s after its last message and reports a timeout")
	func expiry() async throws {
		let clock = ControlManualClock()
		let attempt = ControlConnectionAttempt()
		let channel = NIOAsyncTestingChannel()
		try await channel.connect(to: SocketAddress(ipAddress: "127.0.0.1", port: 1))
		try attempt.register(channel)
		let watchdog = ControlMapWatchdog(clock: clock)
		try await withThrowingTaskGroup(of: Void.self) { group in
			group.addTask {
				await #expect(throws: MapPollingError.connection(.timedOut)) {
					try await watchdog.run(attempt: attempt) {
						try await channel.closeFuture.get()
						throw MapPollingError.truncatedResponse
					}
				}
			}
			#expect(await clock.waitForSleepers(1))
			await clock.advance(by: .seconds(100))
			// A message at 100 s moves the deadline to 220 s.
			watchdog.pause()
			watchdog.rearm()
			await clock.advance(by: .seconds(100))
			#expect(await clock.waitForSleepers(1))
			#expect(channel.isActive)
			await clock.advance(by: .seconds(20))
			try await group.waitForAll()
		}
		#expect(!channel.isActive)
	}

	@Test("A paused watchdog never expires while a message is processed")
	func paused() async throws {
		let clock = ControlManualClock()
		let attempt = ControlConnectionAttempt()
		let channel = NIOAsyncTestingChannel()
		try await channel.connect(to: SocketAddress(ipAddress: "127.0.0.1", port: 1))
		try attempt.register(channel)
		let watchdog = ControlMapWatchdog(clock: clock)
		let (finished, finish) = AsyncStream<Void>.makeStream()
		try await withThrowingTaskGroup(of: Void.self) { group in
			group.addTask {
				try await watchdog.run(attempt: attempt) {
					watchdog.pause()
					for await _ in finished {}
				}
			}
			#expect(await clock.waitForSleepers(1))
			await clock.advance(by: .seconds(600))
			#expect(await clock.waitForSleepers(1))
			#expect(channel.isActive)
			finish.finish()
			try await group.waitForAll()
		}
		#expect(channel.isActive)
		try await channel.close()
	}
}
