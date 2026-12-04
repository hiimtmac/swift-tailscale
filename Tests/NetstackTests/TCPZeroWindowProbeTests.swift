// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Testing
import Tunnel
import Wire

@testable import Netstack

/// gVisor google/gvisor#16706 kept rescheduling its shared retransmission timer
/// on each write while the peer's window was zero, so writes less than one RTO
/// apart could postpone the window probe indefinitely. The persist timer here is
/// separate from retransmission and is armed only when none is pending.
@Suite("TCP zero-window probe deadline")
struct TCPZeroWindowProbeTests {
	@Test("A later write leaves the first zero-window probe on its deadline")
	func probeDeadline() throws {
		var socket = TCPConnection.tcpEstablished(capacity: 4096)
		socket.remoteMSS = 512
		socket.tcpFeed(window: 0)
		let first = [UInt8](repeating: 1, count: 100)
		_ = try socket.send(first.span)
		let waiting = socket.poll(now: .zero, mtu: 1520) == nil
		#expect(waiting)
		let armed = socket.probeAt
		let deadline = try #require(armed)
		#expect(deadline > .zero)
		// A second write half the probe interval later must not move the deadline.
		let second = [UInt8](repeating: 2, count: 100)
		_ = try socket.send(second.span)
		let stillWaiting = socket.poll(now: deadline / 2, mtu: 1520) == nil
		#expect(stillWaiting)
		let unchanged = socket.probeAt == deadline
		#expect(unchanged)
		let probed = socket.poll(now: deadline, mtu: 1520) != nil
		#expect(probed)
		// The peer reopens its window: both writes are delivered.
		socket.tcpFeed(window: 65535, now: deadline + .milliseconds(1))
		var delivered = 0
		while let packet = socket.poll(now: deadline + .milliseconds(1), mtu: 1520) {
			let bytes = tcpBytes(packet.bytes)
			let offset = Int(bytes[32] >> 4) * 4
			delivered += max(0, bytes.count - 20 - offset)
		}
		let complete = socket.sendNext == tcpLocalSequence &+ 201 && delivered >= 200
		#expect(complete)
	}
}

@Suite("TCP zero-window probe after the final acknowledgment")
struct TCPZeroWindowFinalACKTests {
	@Test("A FIN acknowledged under a zero window leaves no persist deadline that repeats ACKs")
	func finWait2ZeroWindow() throws {
		var socket = TCPConnection.tcpEstablished(capacity: 4096)
		socket.tcpFeed(window: 0)
		_ = try socket.send([UInt8(7)].span)
		socket.close()
		let waiting = socket.poll(now: .zero, mtu: 1520) == nil
		#expect(waiting)
		let armed = socket.probeAt
		let deadline = try #require(armed)
		// The single queued byte is the probe and carries the FIN.
		let probed = socket.poll(now: deadline, mtu: 1520) != nil
		#expect(probed)
		// The peer acknowledges the byte and the FIN, still advertising a zero window.
		socket.tcpFeed(ack: tcpLocalSequence &+ 3, window: 0, now: deadline + .milliseconds(1))
		let state = socket.state
		#expect(state == .finWait2)
		let cleared = socket.probeAt == nil
		#expect(cleared)
		var emitted = 0
		while emitted < 8, socket.poll(now: deadline * 4, mtu: 1520) != nil { emitted += 1 }
		#expect(emitted <= 1)
	}
}
