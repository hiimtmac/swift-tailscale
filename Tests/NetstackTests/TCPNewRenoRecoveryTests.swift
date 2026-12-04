// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Testing
import Tunnel
import Wire

@testable import Netstack

/// smoltcp retransmits once per three duplicate ACKs. After a burst loss, each
/// later hole then waits for a retransmission timeout. These tests cover the
/// RFC 6582 partial-ACK recovery that replaces that stall.
@Suite("NewReno partial-ACK recovery")
struct TCPNewRenoRecoveryTests {
	@Test("A partial ACK during fast recovery retransmits the next hole immediately")
	func partialACKRetransmitsNextHole() throws {
		var socket = burst()
		for _ in 0..<3 { socket.tcpFeed(window: 65535, now: .milliseconds(10)) }
		expectData(socket.poll(now: .milliseconds(10), mtu: 1520), sequence: tcpLocalSequence &+ 1)
		let point = socket.recoveryPoint
		#expect(point == tcpLocalSequence &+ 2049)
		// The first hole is repaired; the second segment was also lost.
		socket.tcpFeed(ack: tcpLocalSequence &+ 513, window: 65535, now: .milliseconds(20))
		let threshold = socket.cubic.window
		expectData(socket.poll(now: .milliseconds(20), mtu: 1520), sequence: tcpLocalSequence &+ 513)
		// One loss episode reduces the congestion window once.
		let unchangedWindow = socket.cubic.window == threshold
		#expect(unchangedWindow)
		socket.tcpFeed(ack: tcpLocalSequence &+ 2049, window: 65535, now: .milliseconds(30))
		let recovered = socket.recoveryPoint == nil && !socket.recoveryRetransmit
		#expect(recovered)
	}

	@Test("A retransmission timeout ends NewReno recovery")
	func timeoutEndsRecovery() throws {
		var socket = burst()
		for _ in 0..<3 { socket.tcpFeed(window: 65535, now: .milliseconds(10)) }
		expectData(socket.poll(now: .milliseconds(10), mtu: 1520), sequence: tcpLocalSequence &+ 1)
		let armed = socket.retransmitAt
		let deadline = try #require(armed)
		expectData(socket.poll(now: deadline, mtu: 1520), sequence: tcpLocalSequence &+ 1)
		let ended = socket.recoveryPoint == nil
		#expect(ended)
	}

	@Test("SACK-bearing duplicate ACKs trigger fast retransmit while the window shrinks", arguments: [true, false])
	func sackDuplicates(_ sack: Bool) throws {
		var socket = burst()
		for (step, window) in [UInt16(65535), 64000, 62000].enumerated() {
			var segment = TCPSegment(source: tcpRemote, destination: tcpLocal)
			segment.flags = 16
			segment.sequence = tcpRemoteSequence &+ 1
			segment.acknowledgment = tcpLocalSequence &+ 1
			segment.window = window
			segment.carriesSACK = sack
			_ = socket.process(
				segment,
				payload: Span(),
				now: .milliseconds(10 + step),
				initialSequence: tcpLocalSequence
			)
		}
		// Without SACK, smoltcp's unchanged-window rule still applies.
		let retransmitting = socket.fastRetransmit
		#expect(retransmitting == sack)
	}

	@Test("One ACK SACKing three segments above the hole starts fast recovery")
	func sackLossDetection() throws {
		var socket = burst()
		var segment = TCPSegment(source: tcpRemote, destination: tcpLocal)
		segment.flags = 16
		segment.sequence = tcpRemoteSequence &+ 1
		segment.acknowledgment = tcpLocalSequence &+ 1
		segment.window = 60000
		segment.sackBlocks = TCPSelectiveAcknowledgment([
			TCPAcknowledgmentBlock(leftEdge: tcpLocalSequence &+ 513, rightEdge: tcpLocalSequence &+ 2049)
		])
		_ = socket.process(segment, payload: Span(), now: .milliseconds(10), initialSequence: tcpLocalSequence)
		let started = socket.fastRetransmit && socket.recoveryPoint == tcpLocalSequence &+ 2049
		#expect(started)
		expectData(socket.poll(now: .milliseconds(10), mtu: 1520), sequence: tcpLocalSequence &+ 1)
		// More SACK evidence for the same hole does not resend it.
		_ = socket.process(segment, payload: Span(), now: .milliseconds(11), initialSequence: tcpLocalSequence)
		let quiet = !socket.fastRetransmit && !socket.recoveryRetransmit
		#expect(quiet)
	}

	/// Four 512-byte segments fit smoltcp CUBIC's initial 2048-byte window.
	private func burst() -> TCPConnection {
		var socket = TCPConnection.tcpEstablished(capacity: 8192)
		socket.remoteWindow = 65535
		socket.remoteMSS = 512
		socket.tcpFeed(window: 65535)
		let data = [UInt8](repeating: 120, count: 8192)
		do { _ = try socket.send(data.span) } catch { Issue.record("send failed: \(error)") }
		for index in 0..<4 {
			expectData(socket.poll(now: .zero, mtu: 1520), sequence: tcpLocalSequence &+ 1 &+ UInt32(index * 512))
		}
		return socket
	}

	private func expectData(
		_ packet: consuming Packet?,
		sequence: UInt32
	) {
		guard let packet = consume packet else {
			Issue.record("Missing TCP packet")
			return
		}
		let bytes = tcpBytes(packet.bytes)
		let actual = bytes[24..<28].reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
		#expect(actual == sequence)
		#expect(bytes.count == 40 + 512)
	}
}
