// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Audit 4.4 and 4.5: corrections to smoltcp 0.14.0 receive behavior.
import Testing
import Tunnel

@testable import Netstack

@Suite("TCP receive corrections")
struct TCPReceiveCorrectionTests {
	@Test("Data in a segment whose ACK is older than SND.UNA is kept; its ACK and window are ignored")
	func staleACKKeepsData() throws {
		var socket = TCPConnection.tcpEstablished(capacity: 256)
		#expect(try socket.send(Array("abcdef".utf8).span) == 6)
		_ = socket.poll(now: .zero, mtu: 1520)
		// The later segment arrives first and acknowledges everything.
		socket.tcpFeed(
			sequence: tcpRemoteSequence &+ 4,
			ack: tcpLocalSequence &+ 7,
			window: 256,
			payload: Array("456".utf8)
		)
		let acknowledged = socket.sendUnacknowledged
		#expect(acknowledged == tcpLocalSequence &+ 7)
		// The earlier segment carries an older ACK and window.
		socket.tcpFeed(
			sequence: tcpRemoteSequence &+ 1,
			ack: tcpLocalSequence &+ 4,
			window: 16,
			payload: Array("123".utf8)
		)
		let received = try socket.receive(maximumLength: nil).tcpReadBytes()
		#expect(received == Array("123456".utf8))
		let window = socket.remoteWindow
		let unacknowledged = socket.sendUnacknowledged
		#expect(window == 256)
		#expect(unacknowledged == tcpLocalSequence &+ 7)
	}

	@Test("A stale ACK without data is still dropped, as in smoltcp")
	func staleACKWithoutData() throws {
		var socket = TCPConnection.tcpEstablished(capacity: 256)
		_ = try socket.send(Array("abcdef".utf8).span)
		_ = socket.poll(now: .zero, mtu: 1520)
		socket.tcpFeed(ack: tcpLocalSequence &+ 7, window: 256)
		let reply = socket.tcpFeed(ack: tcpLocalSequence &+ 4, window: 16)
		let dropped = tcpIsEOF(reply)
		#expect(dropped)
		let window = socket.remoteWindow
		#expect(window == 256)
	}

	@Test("Data still in flight when a zero window reopens is retransmitted")
	func reopenedWindowResends() throws {
		var socket = TCPConnection.tcpEstablished(capacity: 256)
		_ = try socket.send(Array("abcdef".utf8).span)
		_ = socket.poll(now: .zero, mtu: 1520)
		// A partial ACK closes the window with three bytes still in flight.
		socket.tcpFeed(ack: tcpLocalSequence &+ 4, window: 0, now: .milliseconds(10))
		let probing = socket.probeAt != nil
		#expect(probing)
		// The peer reopens its window without acknowledging the rest.
		socket.tcpFeed(ack: tcpLocalSequence &+ 4, window: 256, now: .milliseconds(20))
		let next = socket.nextDeadline
		let deadline = try #require(next, "nothing would resend the flight")
		let resent = socket.poll(now: deadline, mtu: 1520)
		let sent = !tcpIsEOF(resent)
		#expect(sent)
		let flight = socket.flightSize
		#expect(flight == 3)
	}
}
