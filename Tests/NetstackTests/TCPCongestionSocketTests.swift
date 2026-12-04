// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Adapted from smoltcp 0.14.0 socket/tcp.rs tests.
import Testing
import Tunnel

@testable import Netstack

@Suite("smoltcp::socket::tcp::test congestion integration")
struct TCPCongestionSocketTests {
	// Upstream's first two regressions explicitly select Reno. Retain their
	// inputs/packet expectations with the wrapper's selected CUBIC controller;
	// both start at 2048 bytes. This does not add a Reno selection API.
	@Test("test_congestion_window_limits_data_in_flight (selected CUBIC)")
	func flightLimit() throws {
		var socket = TCPConnection.tcpEstablished(capacity: 8192)
		socket.remoteWindow = 65535
		socket.remoteMSS = 1024
		let data = [UInt8](repeating: 120, count: 8192)
		_ = try socket.send(data.span)
		expectData(socket.poll(now: .zero, mtu: 1520), sequence: tcpLocalSequence &+ 1, length: 1024)
		expectData(socket.poll(now: .zero, mtu: 1520), sequence: tcpLocalSequence &+ 1025, length: 1024)
		let waiting = !tcpHasPacket(socket.poll(now: .zero, mtu: 1520))
		#expect(waiting)
		socket.tcpFeed(ack: tcpLocalSequence &+ 1025, window: 65535, now: .milliseconds(10))
		expectData(
			socket.poll(now: .milliseconds(10), mtu: 1520),
			sequence: tcpLocalSequence &+ 2049,
			length: 1024
		)
	}

	@Test("test_congestion_window_doesnt_limit_fast_retransmit (selected CUBIC)")
	func fastRetransmit() throws {
		var socket = TCPConnection.tcpEstablished(capacity: 8192)
		socket.remoteWindow = 65535
		socket.remoteMSS = 1024
		socket.tcpFeed(window: 65535)
		let data = [UInt8](repeating: 120, count: 8192)
		_ = try socket.send(data.span)
		expectData(socket.poll(now: .zero, mtu: 1520), sequence: tcpLocalSequence &+ 1, length: 1024)
		expectData(socket.poll(now: .zero, mtu: 1520), sequence: tcpLocalSequence &+ 1025, length: 1024)
		let waiting = !tcpHasPacket(socket.poll(now: .zero, mtu: 1520))
		#expect(waiting)
		for _ in 0..<3 { socket.tcpFeed(window: 65535, now: .milliseconds(10)) }
		expectData(
			socket.poll(now: .milliseconds(20), mtu: 1520),
			sequence: tcpLocalSequence &+ 1,
			length: 1024
		)
		let unchangedTimer = socket.rtt.timeout == .seconds(1)
		#expect(unchangedTimer)
		let recovering = socket.cubic.fastRecovery
		#expect(recovering)
	}

	@Test("test_retransmit_timer_restart_on_partial_ack")
	func partialACKRestartsTimer() throws {
		var socket = TCPConnection.tcpEstablished()
		// The original socket unit test sets MSS directly to six bytes, bypassing
		// handshake negotiation. Retain that setup and the original payload.
		socket.remoteMSS = 6
		// Upstream's established helper has no prior RTT sample.
		socket.rtt = TCPRTTEstimator()
		let data = Array("abcdef012345".utf8)
		_ = try socket.send(data.span)
		expectData(socket.poll(now: .zero, mtu: 1520), sequence: tcpLocalSequence &+ 1, length: 6)
		expectData(socket.poll(now: .zero, mtu: 1520), sequence: tcpLocalSequence &+ 7, length: 6)
		socket.tcpFeed(ack: tcpLocalSequence &+ 7, window: 6, now: .milliseconds(600))
		let deadline = socket.retransmitAt
		#expect(deadline == .milliseconds(2400))
		let waiting = !tcpHasPacket(socket.poll(now: .milliseconds(2399), mtu: 1520))
		#expect(waiting)
		expectData(
			socket.poll(now: .milliseconds(2400), mtu: 1520),
			sequence: tcpLocalSequence &+ 7,
			length: 6
		)
	}

	private func expectData(
		_ packet: consuming Packet?,
		sequence: UInt32,
		length: Int
	) {
		guard let packet = consume packet else {
			Issue.record("Missing TCP packet")
			return
		}
		let bytes = tcpBytes(packet.bytes)
		let actual = bytes[24..<28].reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
		#expect(actual == sequence)
		#expect(bytes.count == 40 + length)
	}
}
