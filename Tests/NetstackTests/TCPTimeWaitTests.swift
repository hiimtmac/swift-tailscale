// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// TIME_WAIT length: smoltcp's 10 s by default, or the stack's configured whole
// seconds (Tailcat selects Go Tailcat 1c61fc2's 5 s).
import Testing

@testable import Netstack

@Suite("TCP TIME_WAIT length")
struct TCPTimeWaitTests {
	/// A simultaneous close that reaches TIME_WAIT at time zero.
	private static func timeWaitSocket(length: Duration?) -> TCPConnection {
		var socket = TCPConnection.tcpEstablished()
		if let length { socket.timeWait = length }
		socket.close()
		_ = socket.poll(now: .zero, mtu: 1520)
		socket.tcpFeed(flags: 17, ack: tcpLocalSequence &+ 2)
		return socket
	}

	@Test("A configured TIME_WAIT closes at its own length; the default stays 10 s")
	func configuredLength() {
		var configured = Self.timeWaitSocket(length: .seconds(5))
		#expect(configured.state == .timeWait)
		_ = configured.poll(now: .milliseconds(4_999), mtu: 1520)
		#expect(configured.state == .timeWait)
		_ = configured.poll(now: .seconds(5), mtu: 1520)
		#expect(configured.state == .closed)

		var standard = Self.timeWaitSocket(length: nil)
		_ = standard.poll(now: .seconds(5), mtu: 1520)
		#expect(standard.state == .timeWait)
		_ = standard.poll(now: .seconds(10), mtu: 1520)
		#expect(standard.state == .closed)
	}

	@Test("A retransmitted FIN restarts the configured TIME_WAIT")
	func retransmittedFINRestarts() {
		var socket = Self.timeWaitSocket(length: .seconds(5))
		// The peer missed our ACK and resends its FIN, now below the window.
		_ = socket.tcpFeed(flags: 17, ack: tcpLocalSequence &+ 2, now: .seconds(3))
		_ = socket.poll(now: .seconds(7), mtu: 1520)
		#expect(socket.state == .timeWait)
		_ = socket.poll(now: .seconds(8), mtu: 1520)
		#expect(socket.state == .closed)
	}

	@Test("The stack applies its configured TIME_WAIT to every connection")
	func stackConfiguration() {
		var configuration = NetstackConfiguration()
		#expect(configuration.tcpTimeWaitSeconds == nil)
		#expect(NetstackConfiguration.nodeRuntime.tcpTimeWaitSeconds == nil)
		configuration.tcpTimeWaitSeconds = 5
		for listening in [false, true] {
			let configured = StackInterface.makeTCPConnection(
				configuration: configuration,
				local: tcpLocal,
				listening: listening
			)
			#expect(configured.timeWait == .seconds(5))
			let standard = StackInterface.makeTCPConnection(
				configuration: NetstackConfiguration(),
				local: tcpLocal,
				listening: listening
			)
			#expect(standard.timeWait == .seconds(10))
		}
	}
}
