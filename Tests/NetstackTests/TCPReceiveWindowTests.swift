// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Compatibility
import Testing
import Tunnel

@testable import Netstack

/// The node offers relayed peers the fixed 64 KiB receive window and peers on a
/// direct path a window up to `tcpDirectReceiveBufferLimit`, grown on demand.
@Suite("TCP path-sized receive windows")
struct TCPReceiveWindowTests {
	@Test("Relayed peers get the fixed window; a direct path opens and later caps it")
	func pathSizedWindow() throws {
		var server = StackInterface(configuration: .nodeRuntime)
		try server.setAddresses([tcpLocal.address])
		let listener = try server.listenTCP(at: tcpLocal)
		var client = StackInterface(configuration: .nodeRuntime)
		try client.setAddresses([tcpRemote.address])
		let connection = try client.connectTCP(from: tcpRemote, to: tcpLocal)
		tcpPump(&client, &server)
		let accepted = try #require(try server.acceptTCP(listener))
		let index = accepted.index
		let limit = try #require(NetstackConfiguration.nodeRuntime.tcpDirectReceiveBufferLimit)
		let relayed = server.tcpSockets[index].connection.receiveWindow
		let shift = server.tcpSockets[index].connection.receiveWindowShift
		let capacity = server.tcpSockets[index].connection.received.buffer.capacity
		#expect(relayed == 64 * 1024)
		// Window scaling is negotiated once, for the largest direct window.
		#expect(shift == Int.bitWidth - limit.leadingZeroBitCount - 16)
		#expect(capacity == 64 * 1024)

		server.setDirectPath(true, toward: [tcpRemote.address])
		let direct = server.tcpSockets[index].connection.receiveWindow
		#expect(direct == limit)
		// The next ACK announces it; the ring grows only as bytes arrive.
		#expect(try client.sendTCP(connection, bytes: [7].span) == 1)
		tcpPump(&client, &server, now: .seconds(1))
		// Past the delayed-ACK deadline, so the server acknowledges the byte.
		tcpPump(&server, &client, now: .seconds(2))
		let scaled = !server.tcpSockets[index].connection.lastWindowUnscaled
		let advertised = Int(server.tcpSockets[index].connection.lastWindow) << shift
		#expect(scaled && advertised >= limit - (1 << shift) - 1 && advertised <= limit)
		let unchangedCapacity = server.tcpSockets[index].connection.received.buffer.capacity
		#expect(unchangedCapacity == 64 * 1024)

		// Returning to the relay caps new windows, but never retracts the edge
		// already advertised.
		server.setDirectPath(false, toward: [tcpRemote.address])
		let retained = server.tcpSockets[index].connection.receiveWindow
		#expect(retained >= advertised)
		let newConnectionsDirect = server.directAddresses.contains(tcpRemote.address)
		#expect(!newConnectionsDirect)
	}

	@Test("Growth keeps out-of-order bytes already written past the committed data")
	func growthKeepsUncommittedBytes() {
		var buffer = TCPReceiveBuffer(capacity: 8, limit: 32, maximumRuns: 4)
		let head: [UInt8] = [0, 1, 2, 3, 4, 5]
		let accepted = buffer.insert(head.span, at: 0)
		buffer.buffer.removeFirst(4)
		// Bytes 10...11 arrive before 6...9 and wrap the 8-byte ring.
		let late: [UInt8] = [10, 11]
		let acceptedLate = buffer.insert(late.span, at: 4)
		// 12...17 no longer fit in eight bytes: growth must keep 10...11.
		let later = (12...17).map(UInt8.init)
		let acceptedLater = buffer.insert(later.span, at: 6)
		let gap: [UInt8] = [6, 7, 8, 9]
		let acceptedGap = buffer.insert(gap.span, at: 0)
		#expect(accepted && acceptedLate && acceptedLater && acceptedGap)
		let grown = buffer.buffer.capacity > 8
		#expect(grown)
		var actual: [UInt8] = []
		while buffer.buffer.count > 0 {
			let run = buffer.buffer.withReadable { tcpBytes($0) }
			actual += run
			buffer.buffer.removeFirst(run.count)
		}
		#expect(actual == (4...17).map(UInt8.init))
	}
}
