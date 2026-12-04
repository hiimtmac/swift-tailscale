// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
import Compatibility
import Testing
import Tunnel

@testable import Netstack

@Suite("TCP hostile ingress replay")
struct TCPHostileTests {
	@Test func prefixesAndMutations() throws {
		var inputs: Set<String> = []
		for record in TCPTranscripts.records.split(separator: "\n") {
			let fields = record.split(separator: "|", omittingEmptySubsequences: false)
			for action in fields[6].split(separator: ";") where action.hasPrefix("i:") {
				inputs.insert(String(action.dropFirst(2)))
			}
		}
		var count = 0
		for text in inputs.sorted() {
			let original = udpUnhex(text)
			for index in 0..<(original.count * 2) {
				var bytes = index < original.count ? Array(original.prefix(index)) : original
				if index >= original.count { bytes[index - original.count] ^= 255 }
				let ipv6 = original[0] >> 4 == 6
				var configuration = NetstackConfiguration()
				configuration.tcpBufferSize = 64
				var stack = StackInterface(configuration: configuration)
				let local = TCPEndpoint(address: IPAddress.udpAddress(ipv6 ? "fd00::1" : "192.168.1.1"), port: 80)
				try stack.setAddresses([local.address])
				_ = try stack.listenTCP(at: local)
				// Recompute transport checksum for mutations that preserve the outer
				// framing, exercising flags/options/window validation beyond checksum rejection.
				if index >= original.count, let header = StackIPHeader(bytes.span, verifyChecksum: false),
					header.payloadRange.count >= 20, header.payloadRange.upperBound <= bytes.count
				{
					let offset = header.payloadRange.lowerBound
					bytes[offset + 16] = 0
					bytes[offset + 17] = 0
					let checksum = header.transportChecksum(
						bytes.span.extracting(header.payloadRange),
						protocolNumber: 6
					)
					bytes[offset + 16] = UInt8(checksum >> 8)
					bytes[offset + 17] = UInt8(truncatingIfNeeded: checksum)
					let encoded = header.encode(bytes.span.extracting(header.payloadRange))
					bytes = tcpBytes(encoded.span)
				}
				let output = stack.process(Packet(bytes.span), now: .zero)
				let pending = stack.pollTCP(now: .zero)
				for index in 0..<output.count { #expect(output[index].count <= 1280) }
				for index in 0..<pending.count { #expect(pending[index].count <= 1280) }
				for index in 0..<stack.tcpSockets.count {
					let buffered = stack.tcpSockets[index].connection.received.buffer.count
					#expect(buffered <= 64)
				}
				count += 1
			}
		}
		#expect(count > 10000)
	}
}

@Suite("TCP receive window bounds")
struct TCPReceiveWindowBoundsTests {
	/// A SYN-ACK advertises an unscaled window, while later checks scale it.
	/// With a 64 KiB ring (shift 1) the scaled edge exceeded the buffer, so a
	/// handshake ACK carrying data past the ring trapped the receive insertion.
	static func scaledHandshake() -> TCPConnection {
		var socket = TCPConnection.tcpListen(capacity: 65536)
		socket.tcpFeed(flags: 2, sequence: tcpRemoteSequence, ack: nil, window: 65535, scale: 7)
		_ = socket.poll(now: .zero, mtu: 1520)
		return socket
	}

	@Test("Handshake ACK data beyond the ring is rejected")
	func beyondRing() {
		var socket = Self.scaledHandshake()
		let reply = socket.tcpFeed(sequence: tcpRemoteSequence &+ 1 &+ 70000, payload: [1, 2, 3, 4])
		let state = socket.state
		let buffered = socket.received.buffer.count
		let replied = reply != nil
		// An out-of-window segment draws a challenge ACK before its ACK is processed.
		#expect(state == .synReceived)
		#expect(buffered == 0)
		#expect(replied)
	}

	@Test("Handshake ACK data is trimmed to the ring")
	func trimmedToRing() {
		var socket = Self.scaledHandshake()
		socket.tcpFeed(payload: [UInt8](repeating: 7, count: 70000))
		let buffered = socket.received.buffer.count
		#expect(buffered == 65536)
	}

	/// A FIN at the advertised edge moves `receiveNext` one past the edge until the
	/// next ACK. A segment half the sequence space ahead then looked in-window and
	/// reached the receive insertion at a 2 GiB offset, trapping the process.
	@Test(
		"Segments after a FIN at the window edge are rejected",
		arguments: [(UInt32(0x7FFF_FFFF), 1), (UInt32(0x7FFF_FFF0), 1400)]
	)
	func finAtWindowEdge(distance: UInt32, length: Int) {
		for pollBeforeFIN in [false, true] {
			var socket = TCPConnection.tcpEstablished()
			let filled = [UInt8](repeating: 7, count: 64)
			if pollBeforeFIN {
				// The application does not read: the next ACK advertises a zero window.
				socket.tcpFeed(payload: filled)
				_ = socket.poll(now: .zero, mtu: 1520)
				socket.tcpFeed(flags: 17, sequence: tcpRemoteSequence &+ 65)
			} else {
				socket.tcpFeed(flags: 17, payload: filled)
			}
			let closing = socket.state
			// Out-of-window data draws at most an ACK and must never reach the ring.
			socket.tcpFeed(
				sequence: socket.receiveNext &+ distance,
				payload: [UInt8](repeating: 9, count: length)
			)
			let buffered = socket.received.buffer.count
			#expect(closing == .closeWait)
			#expect(buffered == 64)
		}
	}
}
