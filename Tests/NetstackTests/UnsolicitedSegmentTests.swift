// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// smoltcp 0.14.0 iface/interface/tcp.rs: segments no socket accepts get an RST.
import Compatibility
import Testing
import Tunnel
import Wire

@testable import Netstack

/// The dataplane admits any TCP segment that is not a bare SYN without a grant (DP3), so
/// such a segment can reach the stack with no connection behind it. The stack must answer
/// with a reset or drop it (RFC 9293 3.10.7.1–2), never deliver data or open a connection.
@Suite("Unsolicited non-SYN TCP segments")
struct UnsolicitedSegmentTests {
	@Test(
		"Closed ports reset non-SYN segments, listeners reset ACKs; nothing is accepted",
		arguments: [false, true],
		[UInt8(0x10), 0x11, 0x18, 0x01, 0x04, 0x14]
	)
	func reset(listening: Bool, flags: UInt8) throws {
		var server = StackInterface(configuration: .nodeRuntime)
		try server.setAddresses([tcpLocal.address])
		let listener = listening ? try server.listenTCP(at: tcpLocal) : nil
		var segment = TCPSegment(source: tcpRemote, destination: tcpLocal)
		segment.flags = flags
		segment.sequence = tcpRemoteSequence
		if flags & 0x10 != 0 { segment.acknowledgment = 777 }
		let payload: [UInt8] = flags & 0x08 != 0 ? [1, 2, 3] : []
		let replies = server.process(segment.encode(payload.span), now: .zero)
		let polled = server.pollTCP(now: .zero).count
		#expect(polled == 0)
		let count = replies.count
		// RFC 9293 3.10.7.2: LISTEN resets an ACK but drops other non-SYN segments.
		if flags & 0x04 != 0 || (listening && flags & 0x10 == 0) {
			#expect(count == 0)
		} else {
			try #require(count == 1)
			let (reset, acknowledges, ports, sequence) = try tcpFields(replies[0])
			#expect(reset)
			#expect(ports == (tcpLocal.port, tcpRemote.port))
			// RFC 9293: an ACK-bearing segment is answered at its acknowledgment number.
			if flags & 0x10 != 0 { #expect(sequence == 777 && !acknowledges) }
		}
		if let listener { #expect(try server.acceptTCP(listener) == nil) }
	}
}

private func tcpFields(_ packet: borrowing Packet) throws -> (Bool, Bool, (UInt16, UInt16), UInt32) {
	let bytes = packet.bytes
	let header = try IPv4HeaderView(bytes)
	let tcp = try TCPHeaderView(bytes.extracting(header.headerLength...))
	return (tcp.rst, tcp.ack, (tcp.sourcePort, tcp.destinationPort), tcp.sequenceNumber)
}
