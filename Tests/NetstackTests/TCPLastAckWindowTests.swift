// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// The pinned smoltcp 0.14.0 wire reproducer retains the stalled result in
// Validation/References/Netstack/tcp-last-ack-rust.json. This bounded correction
// accepts window updates while data is queued; other duplicate ACKs stay gated.
import Testing
import Tunnel

@testable import Netstack

@Suite("TCP LAST_ACK window reopening")
struct TCPLastAckWindowTests {
	@Test("A window update releases queued data while closing", arguments: [false, true])
	func reopenedWindow(noDelay: Bool) throws(any Error) {
		var socket = TCPConnection.tcpEstablished()
		socket.noDelay = noDelay
		socket.tcpFeed(flags: 17, window: 0)
		_ = try socket.send(Array("tail".utf8).span)
		socket.close()
		_ = socket.poll(now: .zero, mtu: 1520)
		socket.tcpFeed(sequence: tcpRemoteSequence &+ 2, window: 64, now: .milliseconds(1))
		let window = socket.remoteWindow
		#expect(window == 64)
		let packet = socket.poll(now: .milliseconds(2), mtu: 1520)
		if let packet = consume packet {
			#expect(Array(copying: packet.bytes.extracting(40...)) == Array("tail".utf8))
			#expect(packet.bytes[33] & 1 == 1)
		} else {
			Issue.record("Queued tail waited for the zero-window probe despite a reopened window")
		}
		socket.tcpFeed(sequence: tcpRemoteSequence &+ 2, ack: tcpLocalSequence &+ 5, window: 64, now: .milliseconds(3))
		let dataOnly = socket.acknowledgedLocalFIN
		#expect(!dataOnly)
		socket.tcpFeed(sequence: tcpRemoteSequence &+ 2, ack: tcpLocalSequence &+ 6, window: 64, now: .milliseconds(4))
		let drained = socket.acknowledgedLocalFIN
		#expect(drained)
		let state = socket.state
		#expect(state == .closed)
	}

	@Test("A duplicate FIN acknowledgment without queued data retains the challenge response")
	func duplicateFINACK() {
		var socket = TCPConnection.tcpEstablished()
		socket.tcpFeed(flags: 17)
		socket.close()
		_ = socket.poll(now: .zero, mtu: 1520)
		let reply = socket.tcpFeed(sequence: tcpRemoteSequence &+ 2, window: 64, now: .milliseconds(1))
		let state = socket.state
		let window = socket.remoteWindow
		#expect(state == .lastAck)
		#expect(window == 256)
		let replied = reply != nil
		#expect(replied)
	}

	@Test("Queued bytes preserve unchanged-window and invalid-ACK checks", arguments: [false, true])
	func rejectedUpdate(invalidACK: Bool) throws(any Error) {
		var socket = TCPConnection.tcpEstablished()
		socket.tcpFeed(flags: 17, window: 0)
		_ = try socket.send(Array("tail".utf8).span)
		socket.close()
		_ = socket.poll(now: .zero, mtu: 1520)
		let reply = socket.tcpFeed(
			sequence: tcpRemoteSequence &+ 2,
			ack: tcpLocalSequence &+ (invalidACK ? 100 : 1),
			window: invalidACK ? 64 : 0,
			now: .milliseconds(1)
		)
		let state = socket.state
		let window = socket.remoteWindow
		let queued = socket.transmitted.count
		let replied = reply != nil
		#expect(state == .lastAck)
		#expect(window == 0)
		#expect(queued == 4)
		#expect(replied)
	}
}
