// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Compatibility
import Testing
import Tunnel
import Wire

@testable import Netstack

/// A relay↔direct path change resets congestion and RTT state toward the peer,
/// so losses on the DERP path do not throttle the direct path that replaces it.
@Suite("TCP path-change congestion reset")
struct TCPPathResetTests {
	@Test("Connections toward a changed peer restart congestion; others keep it")
	func resetTowardPeer() throws {
		var server = StackInterface(configuration: .nodeRuntime)
		try server.setAddresses([tcpLocal.address])
		let listener = try server.listenTCP(at: tcpLocal)
		var client = StackInterface(configuration: .nodeRuntime)
		try client.setAddresses([tcpRemote.address])
		let connection = try client.connectTCP(from: tcpRemote, to: tcpLocal)
		tcpPump(&client, &server)
		_ = try server.acceptTCP(listener)
		client.tcpSockets[connection.index].connection.cubic.window = 4096
		client.tcpSockets[connection.index].connection.cubic.threshold = 4096
		client.tcpSockets[connection.index].connection.cubic.remoteWindow = 32768
		let minimum = client.tcpSockets[connection.index].connection.rtt.minimumMilliseconds

		client.resetCongestion(toward: [tcpRemote.address])
		#expect(client.tcpSockets[connection.index].connection.cubic.threshold == 4096)

		client.resetCongestion(toward: [tcpLocal.address])
		let cubic = client.tcpSockets[connection.index].connection.cubic
		#expect(cubic.threshold == Int.max)
		#expect(cubic.window != 4096)
		#expect(cubic.remoteWindow == 32768)
		let rtt = client.tcpSockets[connection.index].connection.rtt
		#expect(!rtt.measured)
		#expect(rtt.minimumMilliseconds == minimum)
		#expect(try client.tcpState(connection) == .established)
		#expect(try client.sendTCP(connection, bytes: [7].span) == 1)
	}

	/// N13: data in flight when a peer falls back from a direct path to DERP was
	/// sent on the lost path, so it is resent at once rather than at the
	/// backed-off retransmission timeout. Moving to a direct path resends nothing.
	@Test("Falling back to the relay resends the lost flight at once", arguments: [true, false])
	func promptResend(lost: Bool) throws {
		var server = StackInterface(configuration: .nodeRuntime)
		try server.setAddresses([tcpLocal.address])
		let listener = try server.listenTCP(at: tcpLocal)
		var client = StackInterface(configuration: .nodeRuntime)
		try client.setAddresses([tcpRemote.address])
		let connection = try client.connectTCP(from: tcpRemote, to: tcpLocal)
		tcpPump(&client, &server)
		_ = try server.acceptTCP(listener)
		#expect(try client.sendTCP(connection, bytes: Array(repeating: 7, count: 100).span) == 100)
		let start: Duration = .seconds(1)
		let sent = client.pollTCP(now: start)
		#expect(sent.count == 1)
		let unacknowledged = client.tcpSockets[connection.index].connection.sendUnacknowledged
		let deadline = client.tcpSockets[connection.index].connection.retransmitAt
		#expect(deadline.map { $0 > start + .milliseconds(100) } == true)

		client.resetCongestion(toward: [tcpLocal.address], flightLost: lost)
		let resent = client.pollTCP(now: start + .milliseconds(1))
		#expect(resent.count == (lost ? 1 : 0))
		if lost, resent.count == 1 {
			let sequence = try Self.sequence(of: resent[0])
			#expect(sequence == unacknowledged)
		}
	}

	static func sequence(of packet: borrowing Packet) throws -> UInt32 {
		let bytes = packet.bytes
		let header = try IPv4HeaderView(bytes)
		return try TCPHeaderView(bytes.extracting(header.headerLength...)).sequenceNumber
	}
}
