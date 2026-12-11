// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// A sender that filled the receive window and lost that data keeps SND.NXT
// at the window's right edge, so its pure ACKs carry that sequence number.
// gVisor's header.Acceptable and Linux's tcp_sequence accept a zero-length
// segment there; smoltcp 0.14.0 (and RFC 9293's strict test) does not, which
// stalled a Go Tailcat stream after a path change (TCP N12).
import Testing
import Tunnel

@testable import Netstack

@Suite("TCP pure ACKs at the receive window's right edge")
struct TCPRightEdgeACKTests {
	/// The sequence number just past the window this connection advertised.
	static func rightEdge(_ socket: borrowing TCPConnection) throws -> UInt32 {
		let lastACK = socket.lastACK
		return try #require(lastACK) &+ (UInt32(socket.lastWindow) << socket.receiveWindowShift)
	}

	/// An established connection with four unacknowledged bytes in flight.
	static func sending() throws -> TCPConnection {
		var socket = TCPConnection.tcpEstablished()
		_ = try socket.send(Array("data".utf8).span)
		_ = socket.poll(now: .zero, mtu: 1520)
		return socket
	}

	@Test("A pure ACK whose sequence is the right edge acknowledges sent data")
	func acceptedAtEdge() throws {
		var socket = try Self.sending()
		let edge = try Self.rightEdge(socket)
		let next = socket.receiveNext
		#expect(edge != next)
		let reply = socket.tcpFeed(sequence: edge, ack: tcpLocalSequence &+ 5, now: .milliseconds(1))
		let replied = reply != nil
		let queued = socket.transmitted.count
		let unacknowledged = socket.sendUnacknowledged
		#expect(queued == 0)
		#expect(unacknowledged == tcpLocalSequence &+ 5)
		#expect(!replied)
	}

	@Test("A pure ACK one past the right edge is still out of window")
	func rejectedPastEdge() throws {
		var socket = try Self.sending()
		let edge = try Self.rightEdge(socket)
		let reply = socket.tcpFeed(sequence: edge &+ 1, ack: tcpLocalSequence &+ 5, now: .milliseconds(1))
		let replied = reply != nil
		let queued = socket.transmitted.count
		#expect(queued == 4)
		#expect(replied)
	}

	@Test("A closed window still accepts only a pure ACK at RCV.NXT")
	func zeroWindow() throws {
		var socket = TCPConnection.tcpEstablished()
		socket.tcpFeed(payload: Array(repeating: 7, count: 64))
		_ = try socket.send(Array("data".utf8).span)
		_ = socket.poll(now: .zero, mtu: 1520)
		let next = socket.receiveNext
		let window = socket.receiveWindow
		#expect(window == 0)
		socket.tcpFeed(sequence: next &+ 1, ack: tcpLocalSequence &+ 5, now: .milliseconds(1))
		let rejected = socket.transmitted.count
		#expect(rejected == 4)
		socket.tcpFeed(sequence: next, ack: tcpLocalSequence &+ 5, now: .milliseconds(2))
		let accepted = socket.transmitted.count
		#expect(accepted == 0)
	}
}
