// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Reference provenance: Fixtures/TCPCongestionTranscripts.swift.
import Testing

@testable import Netstack

@Suite("Pinned CUBIC and RTT event transcripts")
struct TCPCongestionDifferentialTests {
	@Test func reference() {
		var count = 0
		for record in TCPCongestionTranscripts.records.split(separator: "\n") {
			let fields = record.split(separator: "|")
			let expected = fields[2].split(separator: ";")
			var cubic = TCPCubic()
			var rtt = TCPRTTEstimator()
			for (index, action) in fields[1].split(separator: ";").enumerated() {
				let f = action.split(separator: ":")
				let now = Duration.microseconds(Int64(f[1])!)

				func flight(_ index: Int) -> Int {
					f[index] == "w" ? max(0, cubic.window - cubic.mss) : Int(f[index])!
				}

				switch f[0] {
				case "m": cubic.setMSS(Int(f[2])!)
				case "w": cubic.remoteWindow = max(cubic.remoteWindow, Int(f[2])!)
				case "r": rtt.sample(UInt32(f[2])!)
				case "a":
					cubic.acknowledged(
						Int(f[2])!,
						inFlight: flight(3),
						at: now,
						rtt: rtt.measured ? rtt.smoothed : 0
					)
				case "l":
					cubic.lost(inFlight: flight(2), at: now)
					rtt.retransmitted(timedOut: false)
				case "t":
					cubic.timedOut(inFlight: flight(2))
					rtt.retransmitted(timedOut: true)
				case "d": cubic.duplicateACK()
				case "p": cubic.absorbIdle(at: now)
				case "s": rtt.sent(at: now, end: UInt32(f[2])!)
				case "k": rtt.acknowledged(at: now, sequence: UInt32(f[2])!)
				default: Issue.record("Unknown reference action")
				}
				let parts = rtt.timeout.components
				let milliseconds = parts.seconds * 1000 + parts.attoseconds / 1_000_000_000_000_000
				let actual =
					"\(cubic.window),\(rtt.measured ? rtt.smoothed : 0),\(milliseconds),\(rtt.measured ? 1 : 0)"
				#expect(
					actual == expected[index],
					Comment(rawValue: "\(fields[0]) action \(index): \(action)")
				)
				count += 1
				if actual != expected[index] { break }
			}
		}
		#expect(count == 8313)
	}
}
