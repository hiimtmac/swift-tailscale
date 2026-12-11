// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Testing
import Tunnel
import Wire

@testable import Netstack

/// Node TCP loss recovery beyond smoltcp: a lost retransmission is resent after
/// a probe timeout instead of the retransmission timeout, and congestion control
/// counts every acknowledged byte when receivers coalesce ACKs.
@Suite("TCP lost retransmission and byte counting")
struct TCPLossRecoveryTests {
	@Test("A retransmitted hole still unacknowledged a probe timeout later is resent")
	func lostRetransmission() throws {
		var socket = TCPConnection.tcpEstablished(capacity: 2048)
		socket.tailLossProbe = true
		socket.remoteWindow = 65535
		socket.remoteMSS = 512
		socket.tcpFeed(window: 65535)
		let data = [UInt8](repeating: 7, count: 2048)
		_ = try socket.send(data.span)
		for index in 0..<4 {
			#expect(sequence(socket.poll(now: .zero, mtu: 1520)) == tcpLocalSequence &+ 1 &+ UInt32(index * 512))
		}
		// Three segments SACKed above the cumulative ACK mark the head lost.
		var segment = TCPSegment(source: tcpRemote, destination: tcpLocal)
		segment.flags = 16
		segment.sequence = tcpRemoteSequence &+ 1
		segment.acknowledgment = tcpLocalSequence &+ 1
		segment.window = 65535
		segment.sackBlocks = TCPSelectiveAcknowledgment([
			TCPAcknowledgmentBlock(leftEdge: tcpLocalSequence &+ 513, rightEdge: tcpLocalSequence &+ 2049)
		])
		_ = socket.process(segment, payload: Span(), now: .milliseconds(1), initialSequence: tcpLocalSequence)
		#expect(sequence(socket.poll(now: .milliseconds(1), mtu: 1520)) == tcpLocalSequence &+ 1)
		#expect(socket.recoveryPoint != nil)
		#expect(socket.nextDeadline == .milliseconds(26))
		#expect(sequence(socket.poll(now: .milliseconds(25), mtu: 1520)) == nil)
		// The retransmission was lost too: resend it long before the 1 s timeout.
		#expect(sequence(socket.poll(now: .milliseconds(26), mtu: 1520)) == tcpLocalSequence &+ 1)
		segment.acknowledgment = tcpLocalSequence &+ 2049
		segment.sackBlocks = nil
		_ = socket.process(segment, payload: Span(), now: .milliseconds(27), initialSequence: tcpLocalSequence)
		#expect(socket.recoveryPoint == nil)
		#expect(socket.flightSize == 0)
	}

	@Test("Recovery consumes a stale tail-loss deadline instead of leaving it in the past")
	func staleProbeDeadline() throws {
		var socket = TCPConnection.tcpEstablished(capacity: 2048)
		socket.tailLossProbe = true
		socket.remoteWindow = 65535
		socket.remoteMSS = 512
		socket.tcpFeed(window: 65535)
		_ = try socket.send([UInt8](repeating: 7, count: 1024).span)
		_ = socket.poll(now: .zero, mtu: 1520)
		_ = socket.poll(now: .zero, mtu: 1520)
		socket.recoveryPoint = socket.sendNext
		socket.retransmittedHole = socket.sendUnacknowledged &+ 512
		#expect(socket.nextDeadline == .milliseconds(25))
		#expect(sequence(socket.poll(now: .milliseconds(25), mtu: 1520)) == nil)
		#expect(socket.probeTimeout == nil)
		#expect(socket.nextDeadline != .milliseconds(25))
	}

	@Test("An outstanding probe outside recovery consumes a later expired probe deadline")
	func outstandingProbeDeadline() throws {
		var socket = TCPConnection.tcpEstablished(capacity: 2048)
		socket.tailLossProbe = true
		socket.remoteWindow = 65535
		socket.remoteMSS = 512
		socket.tcpFeed(window: 65535)
		_ = try socket.send([UInt8](repeating: 7, count: 1024).span)
		_ = socket.poll(now: .zero, mtu: 1520)
		_ = socket.poll(now: .zero, mtu: 1520)
		// A retransmission after timeout recovery re-armed the probe while one was outstanding.
		socket.probeOutstanding = true
		socket.probeTimeout = .milliseconds(25)
		#expect(socket.recoveryPoint == nil)
		#expect(sequence(socket.poll(now: .milliseconds(30), mtu: 1520)) == nil)
		#expect(socket.probeTimeout == nil)
		#expect(socket.nextDeadline.map { $0 > .milliseconds(30) } ?? true)
	}

	@Test("Fast retransmit with only a FIN outstanding keeps the timeout that resends it")
	func finOnlyFastRetransmit() throws {
		var socket = TCPConnection.tcpEstablished()
		socket.close()
		let sentFIN = carriesFIN(socket.poll(now: .zero, mtu: 1520))
		#expect(sentFIN)
		let state = socket.state
		#expect(state == .finWait1)
		for index in 1...3 { socket.tcpFeed(now: .milliseconds(index)) }
		#expect(sequence(socket.poll(now: .milliseconds(4), mtu: 1520)) == nil)
		let armed = socket.retransmitAt
		let deadline = try #require(armed)
		let resentFIN = carriesFIN(socket.poll(now: deadline, mtu: 1520))
		#expect(resentFIN)
	}

	@Test("Byte counting grows slow start by every acknowledged byte, up to the threshold")
	func byteCounting() {
		var counted = TCPCubic()
		counted.setMSS(1024)
		counted.byteCounting = true
		counted.threshold = 8192
		counted.remoteWindow = 65536
		counted.acknowledged(4096, inFlight: 4096, at: .milliseconds(1), rtt: 1)
		#expect(counted.window == 2048 + 4096)
		counted.acknowledged(4096, inFlight: 4096, at: .milliseconds(2), rtt: 1)
		#expect(counted.window == 8192)

		var smoltcp = TCPCubic()
		smoltcp.setMSS(1024)
		smoltcp.threshold = 8192
		smoltcp.remoteWindow = 65536
		smoltcp.acknowledged(4096, inFlight: 4096, at: .milliseconds(1), rtt: 1)
		#expect(smoltcp.window == 2048 + 1024)
	}

	@Test("Byte counting grows the Reno-friendly estimate by the bytes an ACK covers")
	func avoidanceCounting() {
		var counted = TCPCubic()
		counted.setMSS(1000)
		counted.byteCounting = true
		var single = TCPCubic()
		single.setMSS(1000)
		for index in 0..<2 {
			var cubic = index == 0 ? counted : single
			cubic.window = 20_000
			cubic.threshold = 20_000
			cubic.prior = 20_000
			cubic.remoteWindow = 65536
			cubic.acknowledged(10_000, inFlight: 10_000, at: .milliseconds(1), rtt: 1)
			if index == 0 { counted = cubic } else { single = cubic }
		}
		#expect(counted.estimate - 20_000 == 10 * (single.estimate - 20_000))
	}

	private func carriesFIN(_ packet: consuming Packet?) -> Bool {
		guard let packet = consume packet else { return false }
		return packet.bytes[33] & 1 == 1
	}

	private func sequence(_ packet: consuming Packet?) -> UInt32? {
		guard let packet = consume packet else { return nil }
		let bytes = tcpBytes(packet.bytes)
		guard bytes.count > 40 else { return nil }
		return bytes[24..<28].reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
	}
}
