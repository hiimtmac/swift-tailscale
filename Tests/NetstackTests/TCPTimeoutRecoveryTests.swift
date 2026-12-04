// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Testing
import Tunnel
import Wire

@testable import Netstack

/// After a retransmission timeout the sender resends the whole flight from the
/// cumulative ACK. RFC 6582 §3.2 step 4 and RFC 6675 §5.1 keep that flight's
/// SACK evidence from starting fast recovery until the ACK covers the data that
/// was outstanding at the timeout; gVisor records it as `FastRecovery.Last`. Here
/// that evidence still resends the hole at once. After an underlay path change
/// the losses describe the new path, so ordinary recovery applies. See
/// `Sources/Netstack/Netstack.docc/TCPCongestionControl.md`, "Recovery after a timeout".
@Suite("TCP recovery after a retransmission timeout")
struct TCPTimeoutRecoveryTests {
	@Test("SACK evidence from the timed-out flight resends the hole without new recovery or ssthresh")
	func timeoutFlightSACK() throws {
		var socket = flight()
		let highData = tcpLocalSequence &+ 4097
		let threshold = try timeOutAndResend(&socket)
		let guarded = socket.timeoutRecover == highData
		#expect(guarded)
		// The resent fifth segment is lost too. The duplicate ACK repeats the old
		// block, now below the send edge: three segments' worth of SACKed data.
		let now = Duration.seconds(10)
		feed(&socket, ack: tcpLocalSequence &+ 2049, now: now)
		let noNewRecovery = !socket.fastRetransmit && socket.recoveryPoint == nil
		#expect(noNewRecovery)
		// The hole is resent at once rather than after another timeout.
		expectData(socket.poll(now: now, mtu: 1520), sequence: tcpLocalSequence &+ 2049)
		let preserved = socket.cubic.threshold == threshold
		#expect(preserved)
		// An ACK covering the timed-out flight ends the guard.
		feed(&socket, ack: highData, sack: nil, now: now + .milliseconds(1))
		let ended = socket.timeoutRecover == nil
		#expect(ended)
	}

	@Test("After an underlay path change, losses in the resent flight start ordinary recovery")
	func pathChangeSACK() throws {
		var socket = flight()
		let highData = tcpLocalSequence &+ 4097
		_ = try timeOutAndResend(&socket)
		// The peer moved between relay and direct while the flight was outstanding.
		socket.resetPathState()
		let cleared = socket.timeoutRecover == nil && socket.pathChangeEdge == highData
		#expect(cleared)
		let now = Duration.seconds(10)
		feed(&socket, ack: tcpLocalSequence &+ 2049, now: now)
		let recovering = socket.fastRetransmit && socket.recoveryPoint == highData
		#expect(recovering)
		expectData(socket.poll(now: now, mtu: 1520), sequence: tcpLocalSequence &+ 2049)
		// A timeout before the new path's data is acknowledged does not arm the guard.
		let armed = socket.retransmitAt
		let timeout = try #require(armed)
		_ = socket.poll(now: timeout, mtu: 1520)
		let unguarded = socket.timeoutRecover == nil
		#expect(unguarded)
		feed(&socket, ack: highData, sack: nil, now: timeout + .milliseconds(1))
		let ended = socket.pathChangeEdge == nil
		#expect(ended)
	}

	/// Fires the timeout for `flight()` and resends segments 5–8 after the first
	/// segment's resend fills the first hole. Returns the timeout's ssthresh.
	private func timeOutAndResend(_ socket: inout TCPConnection) throws -> Int {
		let armed = socket.retransmitAt
		let timeout = try #require(armed)
		// The ACKs for segments 2–4 and 6–8 were lost: the timer fires first.
		expectData(socket.poll(now: timeout, mtu: 1520), sequence: tcpLocalSequence &+ 1)
		let threshold = socket.cubic.threshold
		// Byte counting opens the window enough to resend 5–8 at once.
		let now = timeout + .milliseconds(1)
		feed(&socket, ack: tcpLocalSequence &+ 2049, now: now)
		for index in 0..<4 {
			expectData(socket.poll(now: now, mtu: 1520), sequence: tcpLocalSequence &+ 2049 &+ UInt32(index * 512))
		}
		let resent = socket.sendNext == tcpLocalSequence &+ 4097
		#expect(resent)
		return threshold
	}

	/// Eight 512-byte segments; the receiver holds 513–2049 and 2561–4097.
	private func flight() -> TCPConnection {
		var socket = TCPConnection.tcpEstablished(capacity: 8192)
		socket.remoteWindow = 65535
		socket.remoteMSS = 512
		socket.cubic.mss = 512
		socket.cubic.window = 4096
		socket.cubic.byteCounting = true
		socket.tcpFeed(window: 65535)
		let data = [UInt8](repeating: 120, count: 4096)
		do { _ = try socket.send(data.span) } catch { Issue.record("send failed: \(error)") }
		for index in 0..<8 {
			expectData(socket.poll(now: .zero, mtu: 1520), sequence: tcpLocalSequence &+ 1 &+ UInt32(index * 512))
		}
		return socket
	}

	private func feed(
		_ socket: inout TCPConnection,
		ack: UInt32,
		sack: TCPAcknowledgmentBlock? = TCPAcknowledgmentBlock(
			leftEdge: tcpLocalSequence &+ 2561,
			rightEdge: tcpLocalSequence &+ 4097
		),
		now: Duration
	) {
		var segment = TCPSegment(source: tcpRemote, destination: tcpLocal)
		segment.flags = 16
		segment.sequence = tcpRemoteSequence &+ 1
		segment.acknowledgment = ack
		segment.window = 65535
		if let sack { segment.sackBlocks = TCPSelectiveAcknowledgment([sack]) }
		_ = socket.process(segment, payload: Span(), now: now, initialSequence: tcpLocalSequence)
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
	}
}
