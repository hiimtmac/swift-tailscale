// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Nagle defaults/sequence adapted from smoltcp 0.14.0
// socket/tcp.rs::test::test_nagle; no-delay exercises set_nagle_enabled(false).
import BART
import Compatibility
import Testing
import Tunnel

@testable import Netstack

@Suite("smoltcp::socket::tcp::test::nagle_options")
struct TCPNoDelayTests {
	@Test("test_nagle")
	func defaultNagle() throws(any Error) {
		var socket = TCPConnection.tcpEstablished()
		socket.remoteMSS = 6
		for text in ["abcdef", "foobar", "aaabbbccc"] {
			_ = try socket.send(Array(text.utf8).span)
			#expect(payload(socket.poll(now: .zero, mtu: 1520)) == Array(text.prefix(6).utf8))
		}
		#expect(payload(socket.poll(now: .zero, mtu: 1520)) == nil)
		socket.tcpFeed(ack: tcpLocalSequence &+ 19)
		#expect(payload(socket.poll(now: .zero, mtu: 1520)) == Array("ccc".utf8))
	}

	@Test("Disabling Nagle releases an already buffered short write without waiting for ACK")
	func queuedWrite() throws(any Error) {
		var socket = TCPConnection.tcpEstablished()
		_ = try socket.send(Array("head".utf8).span)
		#expect(payload(socket.poll(now: .zero, mtu: 1520)) == Array("head".utf8))
		_ = try socket.send(Array("body".utf8).span)
		#expect(payload(socket.poll(now: .zero, mtu: 1520)) == nil)
		socket.noDelay = true
		#expect(payload(socket.poll(now: .zero, mtu: 1520)) == Array("body".utf8))
		// Turning the option off restores normal coalescing.
		socket.noDelay = false
		_ = try socket.send(Array("tail".utf8).span)
		#expect(payload(socket.poll(now: .zero, mtu: 1520)) == nil)
		socket.tcpFeed(ack: tcpLocalSequence &+ 9)
		#expect(payload(socket.poll(now: .zero, mtu: 1520)) == Array("tail".utf8))
	}

	@Test("No-delay preserves flow control and congestion limits", arguments: [true, false])
	func windowLimits(remote: Bool) throws(any Error) {
		var socket = TCPConnection.tcpEstablished()
		socket.noDelay = true
		if remote { socket.remoteWindow = 4 } else { socket.cubic.window = 4 }
		_ = try socket.send(Array("headbody".utf8).span)
		#expect(payload(socket.poll(now: .zero, mtu: 1520)) == Array("head".utf8))
		#expect(payload(socket.poll(now: .zero, mtu: 1520)) == nil)
	}

	@Test("Socket option validates the handle and never affects another connection")
	func handleValidation() throws(any Error) {
		var stack = StackInterface(configuration: .init())
		let handle = try stack.connectTCP(from: tcpLocal, to: tcpRemote)
		try stack.setTCPNoDelay(handle, enabled: true)
		let selected = stack.tcpSockets[handle.index].connection.noDelay
		#expect(selected)
		let other = try stack.connectTCP(from: .init(address: tcpLocal.address, port: 81), to: tcpRemote)
		let unchanged = stack.tcpSockets[other.index].connection.noDelay
		#expect(!unchanged)
		stack.releaseTCP(handle)
		#expect(throws: NetstackError.invalidSocket) { try stack.setTCPNoDelay(handle, enabled: false) }
	}

	private func payload(_ packet: consuming Packet?) -> [UInt8]? {
		guard let packet = consume packet else { return nil }
		let bytes = tcpBytes(packet.bytes)
		let header = Int(bytes[32] >> 4) * 4
		return Array(bytes.dropFirst(20 + header))
	}
}
