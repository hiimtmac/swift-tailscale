// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Compatibility
import Testing
@testable import TransportNative

@testable import Transport

@Suite("ts_netmon::bsd::route_socket::test")
struct NativeNetworkSocketTests {
	@Test("open")
	func open() throws {
		let socket = try NativeNetworkSocket()
		#expect(socket.descriptor >= 0)
	}

	@Test("simple")
	func simple() throws {
		let pair = try NativeNetworkSocketPair()
		let samples: [[UInt8]] = [[2, 0], [4, 0, 1, 2], [34, 0] + Array(repeating: 0xab, count: 32)]
		for bytes in samples {
			try pair.first.sendTestMessage(bytes.span)
			let received = try pair.second.receive()
			#expect(received.count == bytes.count)
			for i in bytes.indices { #expect(received[i] == bytes[i]) }
		}
	}

	@Test("arb_msg")
	func arbitrary() throws {
		let pair = try NativeNetworkSocketPair()
		for length in 0..<2046 {
			let full = length + 2
			var bytes = [UInt8(full & 255), UInt8(full >> 8)]
			for i in 0..<length { bytes.append(UInt8(truncatingIfNeeded: i &* 73 &+ length)) }
			try pair.first.sendTestMessage(bytes.span)
			let received = try pair.second.receive()
			#expect(received.count == bytes.count)
			for i in bytes.indices { #expect(received[i] == bytes[i]) }
		}
	}

	@Test("Truncated datagrams are errors, never partial network updates")
	func truncation() throws {
		let pair = try NativeNetworkSocketPair()
		try pair.first.sendTestMessage([2, 0, 1, 2].span)
		do {
			_ = try pair.second.receive(capacity: 2)
			Issue.record("expected truncation error")
		} catch {
			guard case .systemCall(operation: .receive, code: _) = error else {
				Issue.record("unexpected error: \(error)")
				return
			}
		}
		#expect(try pair.second.receive().isEmpty)
	}

	@Test("Idle and socket-pair receives clear multicast metadata")
	func multicastMetadata() throws {
		let pair = try NativeNetworkSocketPair()
		var groups: UInt32 = .max
		#expect(try pair.second.receive(groups: &groups).isEmpty)
		#expect(groups == 0)
		try pair.first.sendTestMessage([1, 2, 3].span)
		groups = .max
		let received = try pair.second.receive(groups: &groups, capacity: 3)
		#expect(received.count == 3)
		for i in 0..<received.count { #expect(received[i] == UInt8(i + 1)) }
		#expect(groups == 0)
	}

	@Test("Invalid receive capacities leave a queued datagram intact", arguments: [0, -1, 16 * 1024 * 1024 + 1])
	func capacity(_ capacity: Int) throws {
		let pair = try NativeNetworkSocketPair()
		try pair.first.sendTestMessage([1].span)
		#expect(throws: NetworkMonitorError.snapshotOverflow) {
			_ = try pair.second.receive(capacity: capacity)
		}
		let received = try pair.second.receive(capacity: 1)
		#expect(received.count == 1)
		#expect(received[0] == 1)
	}

	#if os(Linux) || os(Android)
		@Test("Unknown dump requests are rejected before sending")
		func invalidRequest() throws {
			let socket = try NativeNetworkSocket()
			#expect(throws: NetworkMonitorError.systemCall(operation: .send, code: 22)) {
				try socket.request(kind: 3, sequence: 1)
			}
		}
	#endif
}
