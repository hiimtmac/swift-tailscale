// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Testing
import Tunnel
import Wire

@testable import Netstack

/// RFC 8985 tail-loss probing in the node netstack: a probe replaces a 200 ms+
/// timeout with a 25 ms probe whose SACK reply starts fast recovery.
@Suite("TCP tail-loss probe")
struct TCPTailLossProbeTests {
	@Test("A silent tail is probed, and a SACK reply to the probe starts recovery")
	func probe() throws {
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
		let deadline = socket.nextDeadline
		#expect(deadline == .milliseconds(25))
		#expect(sequence(socket.poll(now: .milliseconds(24), mtu: 1520)) == nil)
		// The probe resends the last in-flight segment.
		#expect(sequence(socket.poll(now: .milliseconds(25), mtu: 1520)) == tcpLocalSequence &+ 1537)
		var segment = TCPSegment(source: tcpRemote, destination: tcpLocal)
		segment.flags = 16
		segment.sequence = tcpRemoteSequence &+ 1
		segment.acknowledgment = tcpLocalSequence &+ 1
		segment.window = 65535
		segment.sackBlocks = TCPSelectiveAcknowledgment([
			TCPAcknowledgmentBlock(leftEdge: tcpLocalSequence &+ 1537, rightEdge: tcpLocalSequence &+ 2049)
		])
		_ = socket.process(segment, payload: Span(), now: .milliseconds(26), initialSequence: tcpLocalSequence)
		#expect(sequence(socket.poll(now: .milliseconds(26), mtu: 1520)) == tcpLocalSequence &+ 1)
	}

	@Test("A lost SYN waits for the retransmission timeout and is never probed")
	func lostSYN() {
		var socket = TCPConnection(
			local: tcpRemote,
			capacity: 2048,
			minimumRetransmissionTimeout: .milliseconds(200),
			outOfOrderRuns: TCPReceiveBuffer.runCapacity
		)
		let probes = socket.tailLossProbe
		#expect(probes)
		socket.connect(to: tcpLocal, sequence: tcpLocalSequence)
		#expect(sequence(socket.poll(now: .zero, mtu: 1520)) == tcpLocalSequence)
		#expect(socket.probeTimeout == nil)
		// A probe in SYN-SENT once re-sent the SYN on every poll without bound.
		for milliseconds in [25, 500, 999] {
			let emitted = emits(socket.poll(now: .milliseconds(milliseconds), mtu: 1520))
			#expect(!emitted)
		}
		#expect(sequence(socket.poll(now: .seconds(1), mtu: 1520)) == tcpLocalSequence)
		let repeated = emits(socket.poll(now: .seconds(1), mtu: 1520))
		#expect(!repeated)
	}

	private func emits(_ packet: consuming Packet?) -> Bool {
		guard let packet = consume packet else { return false }
		_ = consume packet
		return true
	}

	private func sequence(_ packet: consuming Packet?) -> UInt32? {
		guard let packet = consume packet else { return nil }
		let bytes = tcpBytes(packet.bytes)
		guard bytes.count > 40 else { return nil }
		return bytes[24..<28].reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
	}
}
