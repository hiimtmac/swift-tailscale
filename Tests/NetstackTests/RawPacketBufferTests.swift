// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from smoltcp 0.14.0 storage/packet_buffer.rs.
import Testing
import Tunnel

@testable import Netstack

@Suite("smoltcp::storage::packet_buffer::test")
struct RawPacketBufferTests {
	@Test("test_simple")
	func simple() {
		var buffer = RawPacketBuffer(byteCapacity: 16, messageCapacity: 4)
		#expect(append("abcdef", to: &buffer))
		#expect(!append(16, to: &buffer))
		#expect(take(&buffer) == Array("abcdef".utf8))
		#expect(take(&buffer) == nil)
	}

	@Test("test_padding")
	func padding() {
		var buffer = RawPacketBuffer(byteCapacity: 16, messageCapacity: 4)
		#expect(append(6, to: &buffer))
		#expect(append(8, to: &buffer))
		#expect(take(&buffer)?.count == 6)
		#expect(append("abcd", to: &buffer))
		#expect(take(&buffer)?.count == 8)
		#expect(take(&buffer) == Array("abcd".utf8))
		#expect(take(&buffer) == nil)
	}

	@Test("test_padding_with_large_payload")
	func largePadding() {
		var buffer = RawPacketBuffer(byteCapacity: 16, messageCapacity: 4)
		#expect(append(12, to: &buffer))
		#expect(take(&buffer)?.count == 12)
		#expect(append("abcdefghijkl", to: &buffer))
		#expect(take(&buffer) == Array("abcdefghijkl".utf8))
	}

	@Test("test_metadata_full_empty")
	func metadataFull() {
		var buffer = RawPacketBuffer(byteCapacity: 16, messageCapacity: 4)
		#expect(take(&buffer) == nil)
		for _ in 0..<4 { #expect(append(1, to: &buffer)) }
		#expect(!append(1, to: &buffer))
	}

	@Test("test_window_too_small")
	func window() {
		var buffer = RawPacketBuffer(byteCapacity: 16, messageCapacity: 4)
		#expect(append(4, to: &buffer))
		#expect(append(8, to: &buffer))
		#expect(take(&buffer)?.count == 4)
		#expect(!append(16, to: &buffer))
		#expect(take(&buffer)?.count == 8)
	}

	@Test("test_contiguous_window_too_small")
	func contiguousWindow() {
		var buffer = RawPacketBuffer(byteCapacity: 16, messageCapacity: 4)
		#expect(append(4, to: &buffer))
		#expect(append(8, to: &buffer))
		#expect(take(&buffer)?.count == 4)
		#expect(!append(8, to: &buffer))
		#expect(take(&buffer)?.count == 8)
	}

	@Test("test_contiguous_window_wrap")
	func wrap() {
		var buffer = RawPacketBuffer(byteCapacity: 16, messageCapacity: 4)
		#expect(append(15, to: &buffer))
		#expect(take(&buffer)?.count == 15)
		#expect(append(16, to: &buffer))
	}

	@Test("test_capacity_too_small")
	func capacity() {
		var buffer = RawPacketBuffer(byteCapacity: 16, messageCapacity: 4)
		#expect(!append(32, to: &buffer))
	}

	@Test("test_contig_window_prioritized")
	func prioritize() {
		var buffer = RawPacketBuffer(byteCapacity: 16, messageCapacity: 4)
		#expect(append(4, to: &buffer))
		#expect(take(&buffer)?.count == 4)
		#expect(append(5, to: &buffer))
	}

	@Test("Padding can exhaust the last metadata slot; subsequent reads recover")
	func paddingExhaustion() {
		var buffer = RawPacketBuffer(byteCapacity: 16, messageCapacity: 4)
		#expect(append(12, to: &buffer))
		for _ in 0..<3 { #expect(append(1, to: &buffer)) }
		#expect(take(&buffer)?.count == 12)
		#expect(!append(5, to: &buffer))
		for _ in 0..<3 { #expect(take(&buffer)?.count == 1) }
		#expect(take(&buffer) == nil)
		#expect(append(16, to: &buffer))
	}

	@Test("Empty packets consume metadata, including a zero-byte buffer")
	func empty() {
		var buffer = RawPacketBuffer(byteCapacity: 0, messageCapacity: 1)
		#expect(append(0, to: &buffer))
		#expect(!append(0, to: &buffer))
		#expect(take(&buffer) == [])
		#expect(take(&buffer) == nil)
	}

	private func append(
		_ count: Int,
		to buffer: inout RawPacketBuffer
	) -> Bool {
		buffer.append([UInt8](repeating: 0, count: count).span)
	}

	private func append(
		_ text: String,
		to buffer: inout RawPacketBuffer
	) -> Bool {
		buffer.append(Array(text.utf8).span)
	}

	private func take(_ buffer: inout RawPacketBuffer) -> [UInt8]? {
		guard let packet = buffer.take() else { return nil }
		let bytes = packet.bytes
		return bytes.indices.map { bytes[$0] }
	}
}
