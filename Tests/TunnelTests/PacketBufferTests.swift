// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from tailscale-rs b44db0da2dc2, ts_packet/src/lib.rs.
import Bits
import NIOCore
import Testing
import TunnelIO

@Suite("ts_packet::tests")
struct PacketBufferTests {
	@Test("test_packet_mut_hexdump")
	func hexdump() {
		let packet = ByteBuffer(bytes: PacketBufferCases.sequence)
		#expect(packet.readableBytesUInt8Span.hexdumpString(.lower) == PacketBufferCases.lower)
		#expect(packet.readableBytesUInt8Span.hexdumpString(.upper) == PacketBufferCases.upper)
	}

	@Test("test_packet_mut_iter")
	func iteration() {
		let packet = ByteBuffer(bytes: PacketBufferCases.sequence)
		var index = 0
		let bytes = packet.readableBytesUInt8Span
		for byteIndex in bytes.indices {
			let byte = bytes[byteIndex]
			#expect(byte == PacketBufferCases.sequence[index])
			index += 1
		}
		#expect(index == PacketBufferCases.sequence.count)
	}

	@Test("test_packet_mut_iter_mut")
	func mutation() {
		var first = ByteBuffer(bytes: PacketBufferCases.sequence)
		let second = ByteBuffer(bytes: PacketBufferCases.sequence)
		do {
			var raw = first.mutableReadableBytesSpan
			var bytes = MutableSpan<UInt8>(mutating: &raw)
			for index in bytes.indices { bytes[index] &-= 0xFF }
		}
		for index in first.readableBytesUInt8Span.indices {
			#expect(first.readableBytesUInt8Span[index] == PacketBufferCases.sequence[index] &- 0xFF)
			#expect(second.readableBytesUInt8Span[index] == PacketBufferCases.sequence[index])
			#expect(first.readableBytesUInt8Span[index] == second.readableBytesUInt8Span[index] &- 0xFF)
		}
	}

	@Test("test_packet_mut_prepend")
	func prepend() {
		var zeroed = ByteBuffer(bytes: PacketBufferCases.sequence)
		zeroed.prependPacketZeroes(5)
		#expect(zeroed.readableBytes == PacketBufferCases.sequence.count + 5)
		#expect(Array(zeroed.readableBytesView.prefix(5)) == [0, 0, 0, 0, 0])
		#expect(Array(zeroed.readableBytesView.dropFirst(5)) == PacketBufferCases.sequence)

		var populated = ByteBuffer(bytes: PacketBufferCases.sequence)
		let header = PacketBufferCases.keepAlive
		populated.prependPacketBytes(header.span.bytes)
		#expect(populated.readableBytes == PacketBufferCases.sequence.count + 5)
		#expect(Array(populated.readableBytesView.prefix(5)) == PacketBufferCases.keepAlive)
		#expect(Array(populated.readableBytesView.dropFirst(5)) == PacketBufferCases.sequence)
	}
}
