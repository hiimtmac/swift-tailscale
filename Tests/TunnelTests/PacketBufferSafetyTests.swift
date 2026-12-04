// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NIOCore
import Testing
import Tunnel
import TunnelIO

@Suite("Native packet storage retention and mutation isolation")
struct PacketBufferSafetyTests {
	@Test(arguments: [0, 1, 5, 16, 32], [0, 1, 5, 23, 1500])
	func prependWithReaderOffsets(
		consumed: Int,
		length: Int
	) {
		for prefix in [0, 1, 5, 16, 33] {
			let payload = (0..<length).map { UInt8(truncatingIfNeeded: $0) }
			var packet = ByteBuffer(repeating: 0xEE, count: consumed)
			packet.writeBytes(payload)
			packet.moveReaderIndex(forwardBy: consumed)
			let retained = packet
			packet.prependPacketZeroes(prefix)
			#expect(Array(packet.readableBytesView) == Array(repeating: 0, count: prefix) + payload)
			#expect(Array(retained.readableBytesView) == payload)
			let header = PacketBufferCases.keepAlive
			packet.prependPacketBytes(header.span.bytes)
			#expect(
				Array(packet.readableBytesView) == PacketBufferCases.keepAlive
					+ Array(repeating: 0, count: prefix) + payload
			)
			#expect(Array(retained.readableBytesView) == payload)
		}
	}

	@Test("Cloned buffers isolate mutable spans and later appends")
	func cloneMutation() {
		let retained = ByteBuffer(bytes: PacketBufferCases.sequence)
		var changed = retained
		do {
			var raw = changed.mutableReadableBytesSpan
			var bytes = MutableSpan<UInt8>(mutating: &raw)
			for index in bytes.indices { bytes[index] &+= 1 }
		}
		changed.writeRepeatingByte(0xEE, count: 4096)
		#expect(Array(retained.readableBytesView) == PacketBufferCases.sequence)
		#expect(
			Array(changed.readableBytesView.prefix(23)) == PacketBufferCases.sequence.map { $0 &+ 1 }
		)
	}

	@Test(arguments: [0, 1, 2, 5])
	func splitIsolation(at: Int) throws {
		var source = ByteBuffer(bytes: [99, 1, 2, 3, 4, 5])
		source.moveReaderIndex(forwardBy: 1)
		let slice = source.readSlice(length: at)
		var prefix = try #require(slice)
		var suffix = source
		let retainedPrefix = prefix
		let retainedSuffix = suffix
		source.clear()
		source.writeRepeatingByte(0xFF, count: 4096)
		let header = PacketBufferCases.keepAlive
		prefix.prependPacketBytes(header.span.bytes)
		suffix.prependPacketZeroes(5)
		prefix.resizePacket(to: prefix.readableBytes + 32)
		suffix.resizePacket(to: suffix.readableBytes + 32)
		#expect(Array(retainedPrefix.readableBytesView) == Array([1, 2, 3, 4, 5].prefix(at)))
		#expect(Array(retainedSuffix.readableBytesView) == Array([1, 2, 3, 4, 5].dropFirst(at)))
		#expect(
			Array(prefix.readableBytesView.prefix(5 + at)) == PacketBufferCases.keepAlive
				+ Array([1, 2, 3, 4, 5].prefix(at))
		)
		#expect(
			Array(suffix.readableBytesView.prefix(10 - at)) == Array(repeating: 0, count: 5)
				+ Array([1, 2, 3, 4, 5].dropFirst(at))
		)
	}

	@Test("Shrink and regrow clear the old tail, including a nonzero reader index")
	func resize() {
		var packet = ByteBuffer(bytes: [99, 1, 2, 3, 4, 5])
		packet.moveReaderIndex(forwardBy: 1)
		let retained = packet
		packet.resizePacket(to: 2)
		#expect(Array(packet.readableBytesView) == [1, 2])
		packet.resizePacket(to: 5)
		#expect(Array(packet.readableBytesView) == [1, 2, 0, 0, 0])
		packet.resizePacket(to: 0)
		packet.resizePacket(to: 5)
		#expect(Array(packet.readableBytesView) == [0, 0, 0, 0, 0])
		#expect(Array(retained.readableBytesView) == [1, 2, 3, 4, 5])
	}

	@Test("Growth beyond NIO's actual rounded capacity")
	func actualCapacityGrowth() {
		var packet = ByteBufferAllocator().buffer(capacity: 3)
		let capacity = packet.capacity
		packet.writeRepeatingByte(0xAB, count: capacity)
		#expect(packet.capacity == capacity)
		packet.writeInteger(UInt8(0xCD))
		#expect(packet.capacity > capacity)
		#expect(packet.readableBytes == capacity + 1)
		#expect(packet.readableBytesUInt8Span[capacity] == 0xCD)
	}

	@Test("Owned slices survive source destruction")
	func retention() throws {
		func receive() -> ByteBuffer? {
			var source = ByteBuffer(bytes: [99, 1, 2, 3])
			source.moveReaderIndex(forwardBy: 1)
			return source.readSlice(length: 3)
		}

		let packet = try #require(receive())
		#expect(Array(packet.readableBytesView) == [1, 2, 3])
	}

	@Test("Native buffer to uniquely owned tunnel packet survives source reuse")
	func tunnelBoundary() {
		var source = ByteBuffer(bytes: PacketBufferCases.sequence)
		let packet = Packet(source.readableBytesUInt8Span)
		source.clear()
		source.writeRepeatingByte(0xEE, count: 4096)
		let bytes = packet.bytes
		#expect(bytes.count == PacketBufferCases.sequence.count)
		for index in bytes.indices { #expect(bytes[index] == PacketBufferCases.sequence[index]) }
	}

	@Test("Prepend a header borrowed from a retained slice of the same storage")
	func aliasedHeader() throws {
		var packet = ByteBuffer(bytes: [6, 0, 0, 0, 0, 1, 2, 3])
		let header = try #require(packet.getSlice(at: 0, length: 5))
		packet.moveReaderIndex(forwardBy: 5)
		packet.prependPacketBytes(header.readableBytesSpan)
		#expect(Array(packet.readableBytesView) == [6, 0, 0, 0, 0, 1, 2, 3])
		#expect(Array(header.readableBytesView) == [6, 0, 0, 0, 0])
	}

	@Test("Independent task mutations preserve the retained snapshot")
	func concurrentCopies() async {
		let snapshot = ByteBuffer(bytes: PacketBufferCases.sequence)
		await withTaskGroup(of: ByteBuffer.self) { group in
			for value in UInt8(1)...4 {
				group.addTask {
					var packet = snapshot
					packet.prependPacketZeroes(5)
					packet.setRepeatingByte(value, count: 5, at: packet.readerIndex)
					return packet
				}
			}
			for await packet in group {
				#expect(Array(packet.readableBytesView.dropFirst(5)) == PacketBufferCases.sequence)
				#expect((1...4).contains(packet.readableBytesUInt8Span[0]))
			}
		}
		#expect(Array(snapshot.readableBytesView) == PacketBufferCases.sequence)
	}
}
