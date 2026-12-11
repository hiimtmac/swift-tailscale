// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Adapted from smoltcp 0.14.0 socket/tcp.rs tests.
import BART
import Testing
import Tunnel
import Wire

@testable import Netstack

let tcpLocal = TCPEndpoint(address: .v4([192, 168, 1, 1]), port: 80)
let tcpRemote = TCPEndpoint(address: .v4([192, 168, 1, 2]), port: 49500)
let tcpLocalSequence: UInt32 = 10000
let tcpRemoteSequence = UInt32(bitPattern: -10001)

@Suite("smoltcp::socket::tcp::test")
struct TCPStateTests {
	@Test("test_listen_syn") func listenSyn() {
		var socket = TCPConnection.tcpListen()
		socket.tcpFeed(flags: 2, sequence: tcpRemoteSequence, ack: nil)
		let condition1 = socket.state == .synReceived
		#expect(condition1)
		let condition2 = socket.receiveNext == tcpRemoteSequence &+ 1
		#expect(condition2)
		let condition3 = socket.sendUnacknowledged == tcpLocalSequence
		#expect(condition3)
	}

	@Test("test_syn_received_ack") func handshake() {
		let socket = TCPConnection.tcpEstablished()
		let condition4 = socket.state == .established
		#expect(condition4)
		let condition5 = socket.sendUnacknowledged == tcpLocalSequence &+ 1
		#expect(condition5)
	}

	@Test(
		"test_listen_syn_win_scale_buffers",
		arguments: [
			(64, 0), (128, 0), (1024, 0), (65535, 0), (65536, 1), (65537, 1),
			(131071, 1), (131072, 2), (524287, 3), (524288, 4), (655350, 4), (1_048_576, 5),
		]
	)
	func windowScale(_ entry: (Int, Int)) {
		var socket = TCPConnection.tcpListen(capacity: entry.0)
		let condition6 = socket.receiveWindowShift == entry.1
		#expect(condition6)
		socket.tcpFeed(flags: 2, sequence: tcpRemoteSequence, ack: nil, scale: 0)
		let condition7 = socket.receiveWindowShift == entry.1
		#expect(condition7)
	}

	@Test("test_listen_syn_tiny_mss_is_clamped") func tinyMSS() {
		var socket = TCPConnection.tcpListen()
		socket.tcpFeed(flags: 2, sequence: tcpRemoteSequence, ack: nil, mss: 1)
		let condition8 = socket.remoteMSS == 48
		#expect(condition8)
	}

	@Test("test_listen_syn_zero_mss_is_ignored") func zeroMSS() {
		var socket = TCPConnection.tcpListen()
		socket.tcpFeed(flags: 2, sequence: tcpRemoteSequence, ack: nil, mss: 0)
		let condition9 = socket.remoteMSS == 536
		#expect(condition9)
	}

	@Test("test_established_fin") func halfClose() throws {
		var socket = TCPConnection.tcpEstablished()
		socket.tcpFeed(flags: 17)
		let condition10 = socket.state == .closeWait
		#expect(condition10)
		let condition11 = socket.receivedFIN
		#expect(condition11)
		let condition12 = try (socket.receive(maximumLength: nil)).tcpReadEOF()
		#expect(condition12)
		let bytes: [UInt8] = [1, 2, 3]
		let condition13 = try socket.send(bytes.span) == 3
		#expect(condition13)
		let condition14 = tcpHasPacket(socket.poll(now: .zero, mtu: 1520))
		#expect(condition14)
	}

	@Test("test_established_rst") func reset() throws {
		var socket = TCPConnection.tcpEstablished()
		socket.tcpFeed(flags: 4, ack: nil)
		let condition15 = socket.state == .closed
		#expect(condition15)
		#expect(throws: NetstackError.invalidSocketState) { _ = try socket.receive(maximumLength: nil) }
	}

	@Test("test_established_fin_after_missing") func outOfOrderFIN() throws {
		var socket = TCPConnection.tcpEstablished()
		socket.tcpFeed(flags: 17, sequence: tcpRemoteSequence &+ 7, payload: Array("ghi".utf8))
		let condition16 = socket.state == .established
		#expect(condition16)
		socket.tcpFeed(payload: Array("abcdef".utf8))
		let condition17 = socket.state == .established
		#expect(condition17)
		let received = try socket.receive(maximumLength: nil)
		// swiftformat:disable:next redundantParens
		let condition18 = (consume received).tcpReadBytes() == Array("abcdefghi".utf8)
		#expect(condition18)
	}

	@Test("test_fin_wait_1_fin_ack") func simultaneousClose() {
		var socket = TCPConnection.tcpEstablished()
		socket.close()
		let condition19 = socket.state == .finWait1
		#expect(condition19)
		_ = socket.poll(now: .zero, mtu: 1520)
		socket.tcpFeed(flags: 17, ack: tcpLocalSequence &+ 2)
		let condition20 = socket.state == .timeWait
		#expect(condition20)
		_ = socket.poll(now: .zero, mtu: 1520)
		_ = socket.poll(now: .seconds(10), mtu: 1520)
		let condition21 = socket.state == .closed
		#expect(condition21)
	}

	@Test("test_close_wait_close") func passiveClose() {
		var socket = TCPConnection.tcpEstablished()
		socket.tcpFeed(flags: 17)
		socket.close()
		let condition22 = socket.state == .lastAck
		#expect(condition22)
		_ = socket.poll(now: .zero, mtu: 1520)
		socket.tcpFeed(sequence: tcpRemoteSequence &+ 2, ack: tcpLocalSequence &+ 2)
		let condition23 = socket.state == .closed
		#expect(condition23)
	}

	@Test("test_established_send_buf_gt_win") func boundedSend() throws {
		var socket = TCPConnection.tcpEstablished()
		let bytes = [UInt8](repeating: 42, count: 100)
		let condition24 = try socket.send(bytes.span) == 64
		#expect(condition24)
		let condition25 = try socket.send(bytes.span) == 0
		#expect(condition25)
		_ = socket.poll(now: .zero, mtu: 1520)
		socket.tcpFeed(ack: tcpLocalSequence &+ 65)
		let condition26 = try socket.send(bytes.span) == 64
		#expect(condition26)
	}
}

@Suite("ts_netstack_smoltcp::tests::wrong_ip_version")
struct TCPVersionTests {
	@Test("mismatched_ips_tcp") func mismatched() {
		var stack = StackInterface(configuration: .init())
		let v4 = TCPEndpoint(address: .v4([1, 2, 3, 4]), port: 5678)
		let v6 = TCPEndpoint(
			address: .v6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x12, 0x34]),
			port: 5678
		)
		#expect(throws: NetstackError.wrongIPVersion) { try stack.connectTCP(from: v4, to: v6) }
		#expect(throws: NetstackError.wrongIPVersion) { try stack.connectTCP(from: v6, to: v4) }
	}
}

func tcpBytes(_ bytes: Span<UInt8>) -> [UInt8] {
	bytes.indices.map { bytes[$0] }
}

func tcpHasPacket(_ packet: borrowing Packet?) -> Bool {
	packet != nil
}

func tcpIsEOF(_ packet: borrowing Packet?) -> Bool {
	packet == nil
}

extension TCPConnection {
	static func tcpListen(capacity: Int = 64) -> TCPConnection {
		TCPConnection(local: tcpLocal, capacity: capacity, listening: true)
	}

	static func tcpEstablished(capacity: Int = 64) -> TCPConnection {
		var socket = TCPConnection.tcpListen(capacity: capacity)
		socket.tcpFeed(flags: 2, sequence: tcpRemoteSequence, ack: nil)
		_ = socket.poll(now: .zero, mtu: 1520)
		socket.tcpFeed()
		return socket
	}
}

extension TCPConnection {
	@discardableResult
	mutating func tcpFeed(
		flags: UInt8 = 16,
		sequence: UInt32 = tcpRemoteSequence &+ 1,
		ack: UInt32? = tcpLocalSequence &+ 1,
		window: UInt16 = 256,
		payload: [UInt8] = [],
		mss: UInt16? = nil,
		scale: UInt8? = nil,
		sack: Bool = false,
		now: Duration = .zero
	) -> Packet? {
		var segment = TCPSegment(source: tcpRemote, destination: tcpLocal)
		segment.flags = flags
		segment.sequence = sequence
		segment.acknowledgment = ack
		segment.window = window
		segment.maximumSegmentSize = mss
		segment.windowScale = scale
		segment.sackPermitted = sack
		return process(segment, payload: payload.span, now: now, initialSequence: tcpLocalSequence)
	}
}

extension TCPRead where Buffer == Packet {
	consuming func tcpReadEOF() -> Bool {
		if case .finished = consume self { return true }
		return false
	}
}

extension TCPRead where Buffer == Packet {
	consuming func tcpReadBytes() -> [UInt8] {
		if case .data(let packet) = consume self { return packet.udpBytes() }
		return []
	}
}
