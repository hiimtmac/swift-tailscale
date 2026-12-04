// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// All seventeen Rustdoc examples from tailscale-rs b44db0da2dc2, ts_packet/src/lib.rs.
import Compatibility
import NIOCore
import Testing
import TunnelIO

@Suite("ts_packet Rustdoc at the native ByteBuffer boundary")
struct PacketBufferDocumentationTests {
	@Test("Packet::is_empty")
	func immutableEmpty() {
		#expect(ByteBuffer().readableBytes == 0)
	}

	@Test("Packet::iter")
	func immutableIteration() {
		let packet = ByteBuffer(bytes: [0xAA, 0xBB, 0xCC])
		let bytes = packet.readableBytesUInt8Span
		var iterator = bytes.makeBorrowingIterator()
		#expect(iterator.nextSpan(maxCount: 1)[0] == 0xAA)
		#expect(iterator.nextSpan(maxCount: 1)[0] == 0xBB)
		#expect(iterator.nextSpan(maxCount: 1)[0] == 0xCC)
		#expect(iterator.nextSpan(maxCount: 1).isEmpty == true)
	}

	@Test("Packet::len")
	func immutableLength() {
		#expect(ByteBuffer(bytes: [1, 2, 3]).readableBytes == 3)
	}

	@Test("PacketMut::new")
	func zeroed() {
		var packet = ByteBuffer(repeating: 0, count: 5)
		#expect(packet.readableBytes == 5)
		#expect(Array(packet.readableBytesView) == [0, 0, 0, 0, 0])
		packet.setInteger(UInt8(42), at: 4)
		#expect(Array(packet.readableBytesView) == [0, 0, 0, 0, 42])
	}

	@Test("PacketMut::with_capacity")
	func reserved() {
		let packet = ByteBufferAllocator().buffer(capacity: 5)
		#expect(packet.readableBytes == 0)
		// NIO rounds allocations; the storage contract promises at least the request.
		#expect(packet.capacity >= 5)
	}

	@Test("PacketMut::capacity")
	func capacity() {
		let packet = ByteBufferAllocator().buffer(capacity: 3)
		#expect(packet.readableBytes == 0)
		#expect(packet.capacity >= 3)
	}

	@Test("PacketMut::extend_from_slice (within capacity)")
	func appendWithinCapacity() {
		var packet = ByteBufferAllocator().buffer(capacity: 3)
		let capacity = packet.capacity
		packet.writeBytes([1, 2, 3])
		#expect(packet.readableBytes == 3)
		#expect(packet.capacity == capacity)
	}

	@Test("PacketMut::extend_from_slice (beyond requested capacity)")
	func appendBeyondRequest() {
		var packet = ByteBufferAllocator().buffer(capacity: 3)
		packet.writeBytes([1, 2, 3, 4])
		#expect(packet.readableBytes == 4)
		#expect(packet.capacity >= 4)
		#expect(Array(packet.readableBytesView) == [1, 2, 3, 4])
	}

	@Test("PacketMut::freeze")
	func retainedAcrossTasks() async {
		var mutable = ByteBufferAllocator().buffer(capacity: 4)
		mutable.writeBytes("hello world".utf8)
		let first = mutable
		let second = first
		#expect(first == second)
		await withTaskGroup(of: Void.self) { group in
			group.addTask { #expect(Array(first.readableBytesView) == Array("hello world".utf8)) }
			#expect(Array(second.readableBytesView) == Array("hello world".utf8))
		}
	}

	@Test("PacketMut::is_empty")
	func mutableEmpty() {
		#expect(ByteBuffer(bytes: []).readableBytes == 0)
	}

	@Test("PacketMut::iter")
	func mutableIteration() {
		immutableIteration()
	}

	@Test("PacketMut::iter_mut")
	func mutableIterationWrites() {
		var packet = ByteBuffer(bytes: [0xAA, 0xBB, 0xCC])
		do {
			var raw = packet.mutableReadableBytesSpan
			var bytes = MutableSpan<UInt8>(mutating: &raw)
			for index in bytes.indices { bytes[index] += 1 }
		}
		#expect(Array(packet.readableBytesView) == [0xAB, 0xBC, 0xCD])
	}

	@Test("PacketMut::len")
	func mutableLength() {
		#expect(ByteBuffer(bytes: [1, 2, 3]).readableBytes == 3)
	}

	@Test("PacketMut::truncate")
	func truncate() {
		var packet = ByteBuffer(bytes: [1, 2, 3, 4, 5])
		// Rust keeps three bytes, despite its 'remove count' documentation.
		packet.moveWriterIndex(to: packet.readerIndex + min(3, packet.readableBytes))
		#expect(packet == ByteBuffer(bytes: [1, 2, 3]))
	}

	@Test("PacketMut::truncate_front")
	func truncateFront() {
		var packet = ByteBuffer(bytes: [1, 2, 3, 4, 5])
		packet.moveReaderIndex(forwardBy: 2)
		#expect(packet == ByteBuffer(bytes: [3, 4, 5]))
	}

	@Test("PacketMut::split_off")
	func splitOff() throws {
		var first = ByteBuffer(bytes: [1, 2, 3, 4, 5])
		let second = try #require(first.getSlice(at: first.readerIndex + 2, length: 3))
		first.moveWriterIndex(to: first.readerIndex + 2)
		#expect(first == ByteBuffer(bytes: [1, 2]))
		#expect(second == ByteBuffer(bytes: [3, 4, 5]))
	}

	@Test("PacketMut::split_to")
	func splitTo() throws {
		var first = ByteBuffer(bytes: [1, 2, 3, 4, 5])
		let slice = first.readSlice(length: 2)
		let second = try #require(slice)
		#expect(first == ByteBuffer(bytes: [3, 4, 5]))
		#expect(second == ByteBuffer(bytes: [1, 2]))
	}
}
