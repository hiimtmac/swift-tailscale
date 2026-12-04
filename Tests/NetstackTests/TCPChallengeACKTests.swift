// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// N17: RFC 5961 blind-injection defenses, after gVisor's and Linux's challenge
// ACKs (tcp_validate_incoming, tcp_ack). smoltcp 0.14.0 accepts any in-window
// RST, drops an in-window SYN silently and has no too-old ACK bound.
import Testing
import Tunnel

@testable import Netstack

@Suite("TCP challenge ACKs (N17, RFC 5961)")
struct TCPChallengeACKTests {
	static let rst: UInt8 = 4
	static let syn: UInt8 = 2
	static let ack: UInt8 = 16

	@Test("§3.2: an RST at exactly RCV.NXT resets the connection")
	func exactReset() {
		var socket = TCPConnection.tcpEstablished(capacity: 256)
		let reply = socket.tcpFeed(flags: Self.rst, sequence: tcpRemoteSequence &+ 1, ack: nil)
		let replyDropped = tcpIsEOF(reply)
		#expect(replyDropped)
		#expect(socket.state == .closed)
	}

	@Test("§3.2: another in-window RST gets one rate-limited challenge ACK and does not reset")
	func inWindowReset() {
		var socket = TCPConnection.tcpEstablished(capacity: 256)
		let first = socket.tcpFeed(flags: Self.rst, sequence: tcpRemoteSequence &+ 11, ack: nil)
		let firstSent = tcpHasPacket(first)
		#expect(firstSent)
		#expect(socket.state == .established)
		// RFC 5961 §7 limits challenge ACKs; this stack sends at most one a second per connection.
		let limited = socket.tcpFeed(flags: Self.rst, sequence: tcpRemoteSequence &+ 12, ack: nil)
		let limitedDropped = tcpIsEOF(limited)
		#expect(limitedDropped)
		#expect(socket.state == .established)
		let later = socket.tcpFeed(
			flags: Self.rst,
			sequence: tcpRemoteSequence &+ 13,
			ack: nil,
			now: .seconds(2)
		)
		let laterSent = tcpHasPacket(later)
		#expect(laterSent)
		#expect(socket.state == .established)
		// The peer's answer to the challenge, an exact RST, still resets.
		socket.tcpFeed(flags: Self.rst, sequence: tcpRemoteSequence &+ 1, ack: nil, now: .seconds(2))
		#expect(socket.state == .closed)
	}

	@Test("An RST outside the window is dropped without a reply")
	func outOfWindowReset() {
		var socket = TCPConnection.tcpEstablished(capacity: 256)
		let reply = socket.tcpFeed(flags: Self.rst, sequence: tcpRemoteSequence &+ 100_000, ack: nil)
		let replyDropped = tcpIsEOF(reply)
		#expect(replyDropped)
		#expect(socket.state == .established)
	}

	@Test(
		"§4: any SYN on an established connection gets a challenge ACK and changes nothing",
		arguments: [
			(Self.syn, false, UInt32(1)), (Self.syn | Self.ack, true, UInt32(1)), (Self.syn, false, UInt32(50_000)),
		]
	)
	func synchronizedSYN(flags: UInt8, carriesACK: Bool, offset: UInt32) {
		var socket = TCPConnection.tcpEstablished(capacity: 256)
		let reply = socket.tcpFeed(
			flags: flags,
			sequence: tcpRemoteSequence &+ offset,
			ack: carriesACK ? tcpLocalSequence &+ 1 : nil
		)
		let replySent = tcpHasPacket(reply)
		#expect(replySent)
		#expect(socket.state == .established)
		let next = socket.receiveNext
		#expect(next == tcpRemoteSequence &+ 1)
	}

	@Test("§4 applies after the handshake: CLOSE-WAIT answers a SYN with a challenge ACK")
	func closeWaitSYN() {
		var socket = TCPConnection.tcpEstablished(capacity: 256)
		socket.tcpFeed(flags: Self.ack | 1, sequence: tcpRemoteSequence &+ 1)
		#expect(socket.state == .closeWait)
		let reply = socket.tcpFeed(flags: Self.syn, sequence: tcpRemoteSequence &+ 2, ack: nil, now: .seconds(2))
		let replySent = tcpHasPacket(reply)
		#expect(replySent)
		#expect(socket.state == .closeWait)
	}

	@Test("§5.2: data whose ACK is older than SND.UNA minus the largest window is dropped with a challenge ACK")
	func tooOldACK() throws {
		var socket = TCPConnection.tcpEstablished(capacity: 256)
		#expect(try socket.send(Array("abcdef".utf8).span) == 6)
		_ = socket.poll(now: .zero, mtu: 1520)
		socket.tcpFeed(ack: tcpLocalSequence &+ 7, window: 256)
		let largest = socket.maximumRemoteWindow
		#expect(largest == 256)
		let reply = socket.tcpFeed(
			sequence: tcpRemoteSequence &+ 1,
			ack: tcpLocalSequence &+ 7 &- 300,
			window: 256,
			payload: Array("xyz".utf8)
		)
		let replySent = tcpHasPacket(reply)
		#expect(replySent)
		let next = socket.receiveNext
		#expect(next == tcpRemoteSequence &+ 1)
		// Within the bound, N16 still keeps the data and ignores the old ACK.
		socket.tcpFeed(
			sequence: tcpRemoteSequence &+ 1,
			ack: tcpLocalSequence &+ 4,
			window: 16,
			payload: Array("xyz".utf8),
			now: .seconds(2)
		)
		let received = try socket.receive(maximumLength: nil).tcpReadBytes()
		#expect(received == Array("xyz".utf8))
		let window = socket.remoteWindow
		#expect(window == 256)
	}
}
