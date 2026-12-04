// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// Swift's default controller (difference N7); the pinned tailscale-rs v0.7.1 wrapper selects none.
/// Congestion audit and throughput gates are tracked separately; ordinary sockets already use this behavior.
struct TCPCubic {
	var maximum = 2048
	var window = 2048
	var mss = 1024
	var threshold = Int.max
	var remoteWindow = 65536
	var offset = 0.0
	var estimate = 2048.0
	var prior = 2048
	var recoveryStart: Duration?
	var fastRecovery = false
	var timeoutRecovery = false
	var idleStart: Duration?
	/// Grow by every acknowledged byte (RFC 3465, as Linux counts acknowledged
	/// packets) instead of smoltcp's one segment per ACK. Receivers that coalesce
	/// ACKs, such as gVisor with GRO, otherwise slow both slow start and recovery.
	var byteCounting = false

	init() {
		recomputeOffset()
	}

	mutating func setMSS(_ value: Int) {
		mss = value
		recomputeOffset()
	}

	mutating func recomputeOffset() {
		// RFC 8312 §4.1: K = cbrt(W_max × (1 − β) / C), with β = 0.7 and C = 0.4.
		offset = Self.cubeRoot(Double(maximum) * (1.0 - 0.7) / (0.4 * Double(mss)))
	}

	mutating func absorbIdle(at now: Duration) {
		if let idleStart, let recoveryStart, now >= idleStart {
			self.recoveryStart = recoveryStart + (now - idleStart)
		}
		idleStart = nil
	}

	mutating func acknowledged(
		_ length: Int,
		inFlight: Int,
		at now: Duration,
		rtt: UInt32
	) {
		let segment = byteCounting ? length : min(length, mss)
		absorbIdle(at: now)
		if inFlight == 0 { idleStart = now }
		guard length > 0 else { return }
		timeoutRecovery = false
		if fastRecovery {
			fastRecovery = false
			window = threshold
			estimate = Double(window)
			return
		}
		if window < threshold {
			let grown = byteCounting ? min(window + segment, max(threshold, window + mss)) : window + segment
			window = max(mss, min(remoteWindow, grown))
			return
		}
		if recoveryStart == nil {
			maximum = window
			offset = 0
			estimate = Double(window)
			recoveryStart = now
		}
		let elapsed = now - recoveryStart!
		guard elapsed >= .zero else { return }
		// smoltcp evaluates its curve at microsecond granularity.
		let parts = elapsed.components
		let seconds = Double(parts.seconds) + Double(parts.attoseconds / 1_000_000_000_000) / 1_000_000
		let x = seconds - offset
		let cubic = 0.4 * Double(mss) * (x * x * x) + Double(maximum)
		let alpha = estimate >= Double(prior) ? 1.0 : 3.0 * (1.0 - 0.7) / (1.0 + 0.7)
		estimate += alpha * Double(mss) * Double(segment) / Double(window)
		if cubic < estimate {
			window = max(mss, Int(min(Double(remoteWindow), estimate)))
			return
		}
		let ahead = seconds + max(0.001, Double(rtt) / 1000) - offset
		let target = min(
			1.5 * Double(window),
			0.4 * Double(mss) * (ahead * ahead * ahead) + Double(maximum)
		)
		let increment = max(0, Int(target) - window) * segment / window
		window = max(mss, min(remoteWindow, window + increment))
	}

	mutating func duplicateACK() {
		if fastRecovery { window = max(mss, min(remoteWindow, window + mss)) }
	}

	mutating func lost(
		inFlight: Int,
		at now: Duration
	) {
		idleStart = nil
		guard !fastRecovery else { return }
		prior = window
		maximum = window < maximum ? Int(Double(window) * (1.0 + 0.7) / 2.0) : window
		threshold = max(2 * mss, Int(Double(inFlight) * 0.7))
		window = min(threshold, remoteWindow) + 3 * mss
		recoveryStart = now
		fastRecovery = true
		recomputeOffset()
	}

	mutating func timedOut(inFlight: Int) {
		if !timeoutRecovery {
			threshold = max(2 * mss, Int(Double(inFlight) * 0.7))
			timeoutRecovery = true
		}
		window = mss
		prior = inFlight
		recoveryStart = nil
		fastRecovery = false
		idleStart = nil
	}

	static func cubeRoot(_ value: Double) -> Double {
		guard value >= Double.leastNormalMagnitude, value.isFinite else { return 0 }
		let bits = value.bitPattern
		let mantissa = Double(bitPattern: (bits & 0x000F_FFFF_FFFF_FFFF) | 0x3FF0_0000_0000_0000)
		// Linear cube-root estimate on [1, 2), scaled by the exponent, then one Newton step.
		let estimate = 0.7401.addingProduct(mantissa, 0.2599)
		let exponent = Int((bits >> 52) & 0x7FF) - 1023
		let quotient = exponent >= 0 ? exponent / 3 : (exponent - 2) / 3
		let remainder = exponent - quotient * 3
		let powers: InlineArray<3, Double> = [1.0, 1.2599210498948732, 1.5874010519681994]
		let power = Double(bitPattern: UInt64(quotient + 1023) << 52)
		let x = estimate * power * powers[remainder]
		return (2.0 * x + value / (x * x)) / 3.0
	}
}
