// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from b44db0da ts_control_noise/src/codec.rs.
import CryptoPrimitives
import NIOCore
import NIOEmbedded
import Testing

@testable import Noise

@Suite("ts_control_noise::codec::test")
struct ControlRecordTests {
	@Test("roundtrip")
	func roundtrip() throws {
		var tx = ControlRecordCodec<ControlTx>(key: InlineArray(repeating: 7), nonce: 42)
		var rx = ControlRecordCodec<ControlRx>(key: InlineArray(repeating: 7), nonce: 42)
		let payload = Array("hello".utf8)
		var wire = ByteBuffer()
		try tx.encode(payload.span, into: &wire)
		#expect(Array(wire.readableBytesView) != payload)
		#expect(wire.readableBytes == payload.count + 16 + 3)
		#expect(try rx.decode(from: &wire) == ByteBuffer(bytes: payload))
	}

	@Test("roundtrip_partial")
	func partial() throws {
		var tx = ControlRecordCodec<ControlTx>(key: InlineArray(repeating: 7), nonce: 42)
		var rx = ControlRecordCodec<ControlRx>(key: InlineArray(repeating: 7), nonce: 42)
		var wire = ByteBuffer()
		try tx.encode(Array("hello".utf8).span, into: &wire)
		// Includes Rust's 0..<4 splits and extends coverage to every byte boundary.
		for i in 0..<wire.readableBytes {
			var prefix = wire.getSlice(at: wire.readerIndex, length: i)!
			let before = prefix
			#expect(try rx.decode(from: &prefix) == nil)
			#expect(prefix == before)
		}
		#expect(try rx.decode(from: &wire) == ByteBuffer(string: "hello"))
	}

	@Test("roundtrip_prop", arguments: [1, 2, 15, 16, 17, 255, 256, 4076, 4077])
	func property(count: Int) throws {
		for seed in UInt64(0)..<16 {
			let key = InlineArray<32, UInt8> { UInt8(truncatingIfNeeded: $0 * 31 + Int(seed)) }
			let payload = (0..<count).map { UInt8(truncatingIfNeeded: $0 * 17 + Int(seed)) }
			let nonce = seed &* 0x1020_3040_5060_708
			var tx = ControlRecordCodec<ControlTx>(key: key, nonce: nonce)
			var rx = ControlRecordCodec<ControlRx>(key: key, nonce: nonce)
			var wire = ByteBuffer()
			try tx.encode(payload.span, into: &wire)
			#expect(try rx.decode(from: &wire) == ByteBuffer(bytes: payload))
			#expect(wire.readableBytes == 0)
		}
	}

	@Test("read_write")
	func readWrite() async throws {
		try await streamRoundtrip(Array("hello".utf8))
	}

	@Test("read_write_prop", arguments: [1, 31, 32, 33, 4077, 4078, 8192, 16384])
	func streamProperty(count: Int) async throws {
		try await streamRoundtrip((0..<count).map { UInt8(truncatingIfNeeded: $0 * 17) })
	}

	@Test("Saved upstream proptest regressions", arguments: controlNoiseRegressions.indices)
	func savedRegression(index: Int) async throws {
		let row = controlNoiseRegressions[index]
		let key = controlNoiseHex(row.key)
		try await streamRoundtrip(
			controlNoiseHex(row.payload),
			key: InlineArray { key[$0] },
			nonce: row.nonce
		)
	}

	private func streamRoundtrip(
		_ payload: [UInt8],
		key: InlineArray<32, UInt8> = InlineArray(repeating: 7),
		nonce: UInt64 = 42
	) async throws {
		let channel = NIOAsyncTestingChannel()
		let socket = try await channel.eventLoop.submit {
			try NIOAsyncChannel<ByteBuffer, ByteBuffer>(wrappingChannelSynchronously: channel)
		}.get()
		try await socket.executeThenClose { input, output in
			var writer = ControlNoiseWriter(
				codec: ControlRecordCodec<ControlTx>(key: key, nonce: nonce),
				outbound: output
			)
			var reader = ControlNoiseReader(
				codec: ControlRecordCodec<ControlRx>(key: key, nonce: nonce),
				inbound: input
			)
			try await writer.write(ByteBuffer(bytes: payload))
			if payload.isEmpty {
				let emitted = try await channel.readOutbound(as: ByteBuffer.self)
				#expect(emitted == nil)
				return
			}
			let wire = try await channel.waitForOutboundWrite(as: ByteBuffer.self)
			try await withThrowingTaskGroup(of: Void.self) { group in
				group.addTask {
					var fragments = wire
					// Rust's simplex(32) delivers at most 32 bytes per read. Feed and
					// consume concurrently so NIO's inbound backpressure can make progress.
					while fragments.readableBytes > 0 {
						try await channel.writeInbound(
							fragments.readSlice(length: min(32, fragments.readableBytes))!
						)
					}
				}
				var received = ByteBuffer()
				while received.readableBytes < payload.count {
					let part = try #require(try await reader.read(maximumBytes: 13))
					received.writeImmutableBuffer(part)
				}
				try await group.waitForAll()
				#expect(received == ByteBuffer(bytes: payload))
			}
		}
	}
}

func controlNoiseHex(_ text: String) -> [UInt8] {
	let chars = Array(text.utf8)

	func nibble(_ byte: UInt8) -> UInt8 {
		byte <= 57 ? byte - 48 : byte - 87
	}

	return stride(from: 0, to: chars.count, by: 2).map {
		nibble(chars[$0]) << 4 | nibble(chars[$0 + 1])
	}
}
