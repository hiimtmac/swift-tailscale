// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Audit 4.1 (W4 amended): wireguard-go arms its keepalive only for data
// (device/receive.go timersDataReceived skips empty packets), so two idle
// peers fall silent. Pinned Rust also arms on keepalives, which bounced them.
import Testing

@testable import Tunnel

@Suite("Idle tunnels fall silent")
struct IdleKeepaliveTests {
	@Test("After one data packet, two endpoints send at most one keepalive and stop")
	func idleStops() throws {
		var p = EndpointPair()
		try p.establish()
		var sent: [Int] = []
		for second in 4...400 {
			try p.eventA(second)
			try p.eventB(second)
			let count = p.aToB.count + p.bToA.count
			if count > 0 { sent.append(second) }
			try p.recvA(second)
			try p.recvB(second)
		}
		// B answers A's data with one keepalive after about ten seconds; nothing
		// follows: no keepalive ping-pong and no idle rekey every two minutes.
		#expect(sent.count <= 1, "packets sent at \(sent)")
		#expect(p.localA.isEmpty && p.localB.isEmpty)
	}
}
