// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from ts_netstack_smoltcp/tests/tcp.rs::listener_accepts_half_closed_connection at
// a2a56c41b1db72d50d59d71d35c6669ff9639d14 (BSD-3-Clause).
import BART
import Testing

@testable import Netstack

@Suite("ts_netstack_smoltcp::tests::tcp")
struct TCPHalfClosedAcceptTests {
	@Test("listener_accepts_half_closed_connection")
	func listenerAcceptsHalfClosedConnection() throws {
		let client = TCPEndpoint(address: .v4([100, 64, 0, 2]), port: 32768)
		let server = TCPEndpoint(address: .v4([100, 64, 0, 1]), port: 80)
		var clientStack = StackInterface(configuration: NetstackConfiguration())
		var serverStack = StackInterface(configuration: NetstackConfiguration())
		try clientStack.setAddresses([client.address])
		try serverStack.setAddresses([server.address])
		let listener = try serverStack.listenTCP(at: server)

		// Connect, send a request and close the client, all before the listener
		// accepts, so the accepted connection is already in CLOSE_WAIT. Rust closes
		// by dropping the stream; closing sends the same FIN.
		let connection = try clientStack.connectTCP(from: client, to: server)
		tcpPump(&clientStack, &serverStack)
		#expect(try clientStack.sendTCP(connection, bytes: Array("request".utf8).span) == 7)
		try clientStack.closeTCP(connection)
		tcpPump(&clientStack, &serverStack)

		let accepted = try #require(
			try serverStack.acceptTCP(listener),
			"accept never returned the half-closed connection"
		)
		#expect(try serverStack.tcpState(accepted) == .closeWait)
		#expect(try serverStack.receiveTCP(accepted, maximumLength: 16).tcpReadBytes() == Array("request".utf8))
		serverStack.releaseTCP(accepted)
		clientStack.releaseTCP(connection)
	}
}
