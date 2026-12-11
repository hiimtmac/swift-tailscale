// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Adapted from smoltcp 0.14.0 socket/tcp.rs and congestion/cubic.rs.
import BART
import Compatibility
import Testing

@testable import Netstack

@Suite("TCP retransmission and selected default controller")
struct TCPTimingTests {
	@Test("smoltcp::socket::tcp::test::test_rtt_estimator")
	func estimator() {
		var estimator = TCPRTTEstimator()
		for milliseconds in [
			6000, 5000, 4252, 3692, 3272, 2956, 2720, 2540, 2408, 2308,
			2232, 2176, 2132, 2100, 2076, 2060, 2048, 2036, 2028, 2024, 2020, 2016, 2012, 2012,
		] {
			estimator.sample(2000)
			#expect(estimator.timeout == .milliseconds(milliseconds))
		}
	}

	@Test(
		"smoltcp::socket::tcp::congestion::cubic::test::zero_length_ack_does_not_exit_fast_recovery"
	)
	func zeroACK() {
		var cubic = TCPCubic()
		cubic.setMSS(1024)
		cubic.window = 32 * 1024
		cubic.lost(inFlight: cubic.window, at: .zero)
		let window = cubic.window
		let threshold = cubic.threshold
		cubic.acknowledged(0, inFlight: window - 1024, at: .milliseconds(1), rtt: 0)
		#expect(cubic.fastRecovery)
		#expect(cubic.window == window)
		#expect(cubic.threshold == threshold)
		cubic.acknowledged(1024, inFlight: window - 1024, at: .milliseconds(2), rtt: 0)
		#expect(!cubic.fastRecovery)
		#expect(cubic.window == threshold)
	}

	@Test("smoltcp::socket::tcp::congestion::cubic::test::repeated_rto_holds_ssthresh")
	func repeatedTimeout() {
		var cubic = TCPCubic()
		cubic.setMSS(1024)
		cubic.window = 32 * 1024
		cubic.timedOut(inFlight: 32 * 1024)
		let threshold = cubic.threshold
		#expect(threshold == Int(32.0 * 1024 * 0.7))
		cubic.timedOut(inFlight: 1024)
		#expect(cubic.threshold == threshold)
		cubic.acknowledged(1024, inFlight: 0, at: .milliseconds(2), rtt: 0)
		cubic.timedOut(inFlight: 4 * 1024)
		#expect(cubic.threshold == Int(4.0 * 1024 * 0.7))
	}

	@Test(
		"Injected clock drives SYN retries; cancellation joins its sleeper",
		.timeLimit(.minutes(1))
	)
	func runnerTimer() async {
		let clock = NetstackManualClock()
		let stack = UserspaceStack()
		let local = TCPEndpoint(address: .v4([100, 64, 0, 1]), port: 80)
		let remote = TCPEndpoint(address: .v4([100, 64, 0, 2]), port: 80)
		await withTaskGroup(of: Void.self) { group in
			group.addTask { do throws(NetstackError) { try await stack.run(clock: clock) } catch {} }
			do throws(NetstackError) { try await stack.setAddresses([local.address]) } catch {
				Issue.record(error)
			}
			group.addTask {
				do throws(NetstackError) {
					try await stack.withTCPConnection(from: local, to: remote) { _ in
						Issue.record("Unexpected handshake")
						return ()
					}
				} catch {
					#expect(error == .cancelled || error == .closed)
				}
			}
			do throws(NetstackError) {
				if let first = try await stack.receive() {
					let expected = first[0].udpBytes()
					await clock.waitForSleepers(1)
					await clock.advance(by: .seconds(1))
					if let second = try await stack.receive() {
						#expect(second[0].udpBytes() == expected)
					} else {
						Issue.record("Missing first retry")
					}
					await clock.waitForSleepers(1)
					await clock.advance(by: .seconds(2))
					if let third = try await stack.receive() {
						#expect(third[0].udpBytes() == expected)
					} else {
						Issue.record("Missing second retry")
					}
				} else {
					Issue.record("Missing SYN")
				}
			} catch {
				Issue.record(error)
			}
			group.cancelAll()
		}
		#expect(await clock.pendingSleepCount == 0)
		#expect(await stack.socketWaiterCount == 0)
	}
}
