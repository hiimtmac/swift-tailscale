// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from ts_netstack_smoltcp/tests/tcp.rs::listener_accepts_half_closed_connection at
// 83331e53beee993a853ede9a4d6fd7184beea48a (BSD-3-Clause).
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

		// Connect, send a request and half-close the client, all before the
		// listener accepts, so the accepted connection is already in CLOSE_WAIT.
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

		// The server can still send and the client can still receive...
		#expect(try serverStack.sendTCP(accepted, bytes: Array("response".utf8).span) == 8)
		tcpPump(&serverStack, &clientStack)
		#expect(try clientStack.receiveTCP(connection, maximumLength: 16).tcpReadBytes() == Array("response".utf8))
		// ...but the half-closed client cannot send...
		#expect(throws: NetstackError.invalidSocketState) {
			_ = try clientStack.sendTCP(connection, bytes: Array("half-closed!".utf8).span)
		}
		// ...and the server sees EOF from the client.
		switch try serverStack.receiveTCP(accepted, maximumLength: 16) {
		case .finished: break
		default: Issue.record("Expected EOF after the client's FIN")
		}
		serverStack.releaseTCP(accepted)
		clientStack.releaseTCP(connection)
	}
}
