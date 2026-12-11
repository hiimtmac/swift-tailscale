// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
import Testing
import Tunnel

@testable import Netstack

@Suite("Socket receive buffer selection preserves ring behavior")
struct SocketReceiveBufferTests {
	@Test("UDP packet and array reads share padding, truncation, and empty-message accounting")
	func udp() {
		var buffer = UDPBuffer(byteCapacity: 16, messageCapacity: 4)
		let endpoint = UDPEndpoint(address: .v4([127, 0, 0, 1]), port: 1)
		#expect(buffer.append([UInt8](repeating: 1, count: 12).span, endpoint: endpoint) == true)
		#expect(buffer.append([2, 2, 2].span, endpoint: endpoint) == true)
		guard let first = buffer.take(as: [UInt8].self) else {
			Issue.record("Missing first array read")
			return
		}
		#expect(first.payload == [UInt8](repeating: 1, count: 12))
		#expect(buffer.append([3, 3, 3, 3, 3].span, endpoint: endpoint) == true)
		if let packet = buffer.take() {
			#expect(packet.payload.udpBytes() == [2, 2, 2])
		} else {
			Issue.record("Missing packet read")
		}
		if let truncated = buffer.take(maximumLength: 2, as: [UInt8].self) {
			#expect(truncated.payload == [3, 3])
			#expect(truncated.truncatedLength == 5)
			#expect(truncated.remote == endpoint)
		} else {
			Issue.record("Missing array read after wrap padding")
		}
		#expect(buffer.append(Span<UInt8>(), endpoint: endpoint) == true)
		if let empty = buffer.take(as: [UInt8].self) {
			#expect(empty.payload.isEmpty)
			#expect(empty.truncatedLength == nil)
		} else {
			Issue.record("Empty datagram was lost")
		}
		#expect(buffer.append([UInt8](repeating: 9, count: 16).span, endpoint: endpoint) == true)
		if let replacement = buffer.take(as: [UInt8].self) {
			#expect(replacement.payload == [UInt8](repeating: 9, count: 16))
		} else {
			Issue.record("Ring capacity was not released")
		}
		#expect(first.payload == [UInt8](repeating: 1, count: 12))
		if buffer.take(as: [UInt8].self) != nil { Issue.record("Expected an empty ring") }
	}

	@Test("TCP packet and array reads share partial-read, zero-length, and EOF behavior")
	func tcp() throws {
		var socket = TCPConnection.tcpEstablished()
		socket.tcpFeed(payload: [1, 2, 3, 4])
		let start = socket.receiveBase
		switch try socket.receive(maximumLength: 0, as: [UInt8].self) {
		case .waiting: break
		default: Issue.record("A zero-length read consumed data")
		}
		switch try socket.receive(maximumLength: 2, as: [UInt8].self) {
		case .data(let bytes): #expect(bytes == [1, 2])
		default: Issue.record("Missing partial array read")
		}
		#expect(socket.receiveBase == start &+ 2)
		#expect(try (socket.receive(maximumLength: 1)).tcpReadBytes() == [3])
		switch try socket.receive(maximumLength: nil, as: [UInt8].self) {
		case .data(let bytes): #expect(bytes == [4])
		default: Issue.record("Partial read discarded remaining stream bytes")
		}
		#expect(socket.receiveBase == start &+ 4)
		socket.receivedFIN = true
		switch try socket.receive(maximumLength: nil, as: [UInt8].self) {
		case .finished: break
		default: Issue.record("Missing EOF after draining buffered bytes")
		}
	}
}
