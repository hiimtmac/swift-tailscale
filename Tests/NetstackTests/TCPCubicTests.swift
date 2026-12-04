// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Adapted from smoltcp 0.14.0 socket/tcp/congestion/cubic.rs.
import Testing

@testable import Netstack

@Suite("smoltcp::socket::tcp::congestion::cubic::test")
struct TCPCubicTests {
	private let mss = 1024

	private func ack(
		_ cubic: inout TCPCubic,
		_ length: Int,
		_ milliseconds: Int
	) {
		cubic.acknowledged(
			length,
			inFlight: max(0, cubic.window - mss),
			at: .milliseconds(milliseconds),
			rtt: 0
		)
	}

	@Test("congestion_avoidance_works")
	func avoidance() {
		var cubic = TCPCubic()
		cubic.setMSS(mss)
		cubic.maximum = mss * 32
		cubic.recomputeOffset()
		cubic.window = mss * 32 * 7 / 10
		cubic.threshold = cubic.window
		cubic.recoveryStart = .zero
		for i in 1..<10 {
			let initial = cubic.window
			ack(&cubic, mss, i)
			#expect(cubic.window < initial + mss)
		}
		let before = cubic.window
		for i in 0..<60 { ack(&cubic, mss, i * 100) }
		#expect(cubic.window >= cubic.maximum)
		#expect(cubic.window > before)
		let plateau = cubic.window
		ack(&cubic, mss, 100_000)
		#expect(cubic.window <= plateau + mss)
		for i in 0..<200 { ack(&cubic, mss, 100_000 + i * 100) }
		#expect(cubic.window == cubic.remoteWindow)
	}

	@Test("fast_recovery_works")
	func fastRecovery() {
		var cubic = TCPCubic()
		cubic.setMSS(mss)
		cubic.window = mss * 32
		let initial = cubic.window
		for _ in 0..<3 { cubic.duplicateACK() }
		#expect(cubic.window == initial)
		let threshold = Int(Double(initial / 2) * 0.7)
		cubic.lost(inFlight: initial / 2, at: .zero)
		#expect(cubic.threshold == threshold)
		#expect(cubic.window == threshold + 3 * mss)
		#expect(cubic.maximum == initial)
		#expect(cubic.fastRecovery)
		#expect(cubic.recoveryStart == .zero)
		let recoveryWindow = cubic.window
		for i in 0..<3 {
			for _ in 0..<3 {
				let before = cubic.window
				cubic.duplicateACK()
				#expect(cubic.window == before + mss)
			}
			let before = cubic.window
			let threshold = cubic.threshold
			let maximum = cubic.maximum
			cubic.lost(inFlight: before, at: .milliseconds(i))
			#expect(cubic.window == before)
			#expect(cubic.threshold == threshold)
			#expect(cubic.maximum == maximum)
		}
		#expect(cubic.window == recoveryWindow + mss * 9)
		ack(&cubic, mss, 10)
		#expect(cubic.window == cubic.threshold)
		#expect(!cubic.fastRecovery)
	}

	@Test("slow_start_works")
	func slowStart() {
		var cubic = TCPCubic()
		cubic.setMSS(mss)
		cubic.window = mss * 32
		cubic.threshold = mss * 16
		let maximum = cubic.maximum
		let flight = cubic.window
		cubic.timedOut(inFlight: flight)
		#expect(cubic.threshold == Int(Double(flight) * 0.7))
		#expect(cubic.window == mss)
		#expect(!cubic.fastRecovery)
		#expect(cubic.recoveryStart == nil)
		#expect(cubic.maximum == maximum)
		let initial = cubic.window
		for i in 0..<10 {
			let before = cubic.window
			ack(&cubic, mss * 2, i)
			#expect(cubic.window == before + mss)
		}
		#expect(cubic.window == initial + mss * 10)
		let second = cubic.window
		for i in 0..<10 {
			let before = cubic.window
			ack(&cubic, mss / 2, 10 + i)
			#expect(cubic.window == before + mss / 2)
		}
		#expect(cubic.window == second + mss / 2 * 10)
		let before = cubic.window
		cubic.threshold = before + mss
		ack(&cubic, mss, 30)
		#expect(cubic.window == before + mss)
		#expect(cubic.threshold == before + mss)
	}

	@Test("progress_to_ca_via_rto")
	func avoidanceAfterTimeout() {
		var cubic = TCPCubic()
		cubic.setMSS(mss)
		var time = 0
		let initial = cubic.window
		for _ in 0..<30 {
			time += 1
			ack(&cubic, mss, time)
		}
		#expect(cubic.window == initial + mss * 30)
		#expect(cubic.window < cubic.threshold)
		let before = cubic.window
		cubic.timedOut(inFlight: before)
		#expect(cubic.window == mss)
		#expect(cubic.threshold == Int(Double(before) * 0.7))
		while cubic.window < cubic.threshold {
			time += 1
			let before = cubic.window
			ack(&cubic, mss, time)
			#expect(cubic.window == before + mss)
		}
		#expect(cubic.window < cubic.threshold + mss)
		time += 1
		let entry = cubic.window
		ack(&cubic, mss, time)
		#expect(cubic.maximum == entry)
		#expect(cubic.offset == 0)
		#expect(cubic.window >= entry)
	}

	@Test("progress_to_ca_via_loss")
	func avoidanceAfterLoss() {
		var cubic = TCPCubic()
		cubic.setMSS(mss)
		var time = 0
		let initial = cubic.window
		for _ in 0..<30 {
			time += 1
			ack(&cubic, mss, time)
		}
		#expect(cubic.window == initial + mss * 30)
		#expect(cubic.window < cubic.threshold)
		time += 1
		let threshold = Int(Double(cubic.window) * 0.7)
		cubic.lost(inFlight: cubic.window, at: .milliseconds(time))
		#expect(cubic.threshold == threshold)
		#expect(cubic.window == threshold + 3 * mss)
		#expect(cubic.fastRecovery)
		#expect(cubic.recoveryStart == .milliseconds(time))
		for _ in 0..<9 {
			time += 1
			let before = cubic.window
			cubic.duplicateACK()
			#expect(cubic.window == before + mss)
		}
		time += 1
		ack(&cubic, mss, time)
		#expect(cubic.window == threshold)
		#expect(!cubic.fastRecovery)
		time += 1
		let before = cubic.window
		ack(&cubic, mss, time)
		#expect(cubic.window >= before)
	}

	@Test("fast_convergence_reduces_w_max")
	func convergence() {
		var cubic = TCPCubic()
		cubic.setMSS(mss)
		cubic.maximum = mss * 50
		cubic.window = mss * 30
		let maximum = cubic.maximum
		cubic.lost(inFlight: cubic.window, at: .zero)
		#expect(cubic.maximum < maximum)
	}

	@Test("test_cube_root")
	func cubeRoot() {
		// Independent bisection avoids adding a platform math dependency. Retain
		// the original inputs and 0.0005 relative-error bound.
		for value in stride(from: 1, to: 1_000_000, by: 99) {
			let input = Double(value)
			var low = 0.0
			var high = input
			for _ in 0..<80 {
				let mid = (low + high) / 2
				if mid * mid * mid < input { low = mid } else { high = mid }
			}
			let expected = (low + high) / 2
			#expect(abs(TCPCubic.cubeRoot(input) - expected) / expected < 0.0005)
		}
	}

	@Test("Idle time slides the epoch; sending resumes the curve without idle growth")
	func idleEpoch() {
		var cubic = TCPCubic()
		cubic.window = 32 * mss
		cubic.lost(inFlight: cubic.window, at: .seconds(1))
		cubic.acknowledged(mss, inFlight: 0, at: .seconds(2), rtt: 20)
		let before = cubic.window
		cubic.absorbIdle(at: .seconds(102))
		#expect(cubic.recoveryStart == .seconds(101))
		#expect(cubic.idleStart == nil)
		#expect(cubic.window == before)
	}
}
