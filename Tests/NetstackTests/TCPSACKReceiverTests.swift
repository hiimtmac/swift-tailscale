// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Testing
import Tunnel
import Wire

@testable import Netstack

/// The node keeps up to 32 out-of-order runs and reports four SACK blocks, where
/// smoltcp keeps four runs and reports one; bursty relay loss creates many holes.
@Suite("TCP receiver SACK reporting")
struct TCPSACKReceiverTests {
	@Test("The node receiver keeps more than four out-of-order runs")
	func manyRuns() {
		var buffer = TCPReceiveBuffer(capacity: 4096, maximumRuns: TCPReceiveBuffer.runCapacity)
		let byte: [UInt8] = [1]
		for run in 1...10 {
			let inserted = buffer.insert(byte.span, at: run * 10)
			#expect(inserted)
		}
		let runs = buffer.rangeCount
		#expect(runs == 10)
		var smoltcp = TCPReceiveBuffer(capacity: 4096)
		for run in 1...4 {
			let inserted = smoltcp.insert(byte.span, at: run * 10)
			#expect(inserted)
		}
		let overflow = smoltcp.insert(byte.span, at: 50)
		#expect(!overflow)
	}

	@Test("An ACK reports the newest run first, then up to three others")
	func sackBlocks() throws {
		var segment = TCPSegment(source: tcpLocal, destination: tcpRemote)
		segment.flags = 16
		segment.acknowledgment = 100
		segment.sackRange = (500, 600)
		segment.additionalSACKRanges[0] = (200, 300)
		segment.additionalSACKRanges[1] = (350, 400)
		segment.additionalSACKCount = 2
		let packet = segment.encode(Span())
		let header = StackIPHeader(packet.bytes)
		let ip = try #require(header)
		let decoded = TCPSegment(ip, bytes: packet.bytes.extracting(ip.payloadRange))
		let parsed = try #require(decoded)
		let blocks = try #require(parsed.sackBlocks)
		#expect(blocks.count == 3)
		#expect(blocks[0] == TCPAcknowledgmentBlock(leftEdge: 500, rightEdge: 600))
		#expect(blocks[2] == TCPAcknowledgmentBlock(leftEdge: 350, rightEdge: 400))
	}
}
