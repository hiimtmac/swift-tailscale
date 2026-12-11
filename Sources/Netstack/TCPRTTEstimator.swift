// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

struct TCPRTTEstimator {
	private(set) var measured = false
	private(set) var smoothed: UInt32 = 0
	private var variance: UInt32 = 0
	private(set) var timeout: Duration = .seconds(1)
	private var sampleStart: (Duration, UInt32)?
	private var maximumSent: UInt32?
	private var backoffs = 0
	/// smoltcp's 1 s floor; the node uses gVisor's 200 ms (see NetstackConfiguration).
	var minimumMilliseconds: UInt64 = 1000

	mutating func sent(
		at now: Duration,
		end: UInt32
	) {
		if maximumSent == nil || tcpAfter(end, maximumSent!) {
			maximumSent = end
			if sampleStart == nil { sampleStart = (now, end) }
		}
	}

	mutating func acknowledged(
		at now: Duration,
		sequence: UInt32
	) {
		if let (start, end) = sampleStart, !tcpBefore(sequence, end) {
			sample(UInt32(clamping: (now - start).nonnegativeWholeMilliseconds))
			sampleStart = nil
		}
	}

	mutating func sample(_ milliseconds: UInt32) {
		// Wider intermediates retain Rust's integer rounding without overflow for
		// externally driven clocks or a long-suspended process.
		if measured {
			let difference = UInt64(abs(Int64(smoothed) - Int64(milliseconds)))
			variance = UInt32(clamping: (UInt64(variance) * 3 + difference + 3) / 4)
			smoothed = UInt32(clamping: (UInt64(smoothed) * 7 + UInt64(milliseconds) + 7) / 8)
		} else {
			measured = true
			smoothed = milliseconds
			variance = milliseconds / 2
		}
		let milliseconds = min(60000, max(minimumMilliseconds, UInt64(smoothed) + max(5, UInt64(variance) * 4)))
		timeout = .milliseconds(milliseconds)
		backoffs = 0
	}

	mutating func retransmitted(timedOut: Bool) {
		sampleStart = nil
		if timedOut {
			timeout = min(.seconds(60), timeout * 2)
			backoffs += 1
			if backoffs == 3 {
				backoffs = 0
				measured = false
			}
		}
	}
}
