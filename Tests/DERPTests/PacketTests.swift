// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// New coverage: pinned ts_derp v0.6.1 has no client/send/receive tests.
import DERP
import Keys
import NIOCore
import Testing

@Suite("DERP packet wire policy (new Rust/Go-derived tests)")
struct PacketTests {
	@Test(
		"SendPacket has a destination key and preserves binary payload",
		arguments: [0, 1, 1420, 65536]
	)
	func send(length: Int) throws {
		let key = NodePublicKey(bytes: InlineArray { UInt8($0) })
		let payload = ByteBuffer(bytes: (0..<length).map { UInt8(truncatingIfNeeded: $0) })
		var output = ByteBuffer(bytes: [0xff])
		try PacketCodec.encode(to: key, payload: payload.readableBytesSpan, into: &output)
		#expect(output.readInteger(as: UInt8.self) == 0xff)
		let frame = try #require(try Codec.decode(from: &output))
		#expect(frame.header.type == .sendPacket)
		#expect(frame.body.count == length + 32)
		#expect(derpArray(frame.body.extracting(..<32)) == Array(0..<32))
		#expect(derpArray(frame.body.extracting(32...)) == Array(payload.readableBytesView))
	}

	@Test("Go's 64 KiB send limit rejects atomically")
	func oversized() throws {
		let key = NodePublicKey(bytes: InlineArray(repeating: 0))
		let payload = ByteBuffer(repeating: 0, count: 65537)
		var output = ByteBuffer(bytes: [0xab])
		#expect(throws: ClientError.packetTooLarge(65537)) {
			try PacketCodec.encode(to: key, payload: payload.readableBytesSpan, into: &output)
		}
		#expect(Array(output.readableBytesView) == [0xab])
	}

	@Test("Received packets retain payload after the input buffer is reused")
	func retained() throws {
		var bytes = ByteBuffer()
		let body = ByteBuffer(bytes: Array(repeating: UInt8(7), count: 32) + [0, 255, 128])
		try Codec.encode(type: .recvPacket, body: body.readableBytesSpan, to: &bytes)
		let frame = try #require(try Codec.decode(from: &bytes))
		guard case .packet(let packet) = PacketCodec.receive(frame) else {
			Issue.record("Packet was not delivered")
			return
		}
		bytes.clear()
		bytes.writeRepeatingByte(42, count: 1024)
		#expect(packet.source == NodePublicKey(bytes: InlineArray(repeating: 7)))
		#expect(derpArray(packet.payload) == [0, 255, 128])
	}

	@Test("Short messages and unknown controls are skipped; extended pings echo eight bytes")
	func controls() throws {
		for type in [FrameType.recvPacket, .ping, .peerGone, .keepAlive, .pong, .init(rawValue: 0xff)] {
			for length in [0, 7, 8, 31, 32, 33, 40] {
				var bytes = ByteBuffer()
				let body = ByteBuffer(bytes: (0..<length).map { UInt8($0) })
				try Codec.encode(type: type, body: body.readableBytesSpan, to: &bytes)
				let frame = try #require(try Codec.decode(from: &bytes))
				switch PacketCodec.receive(frame) {
				case .packet(let packet):
					#expect(type == .recvPacket && length >= 32)
					#expect(packet.payload.count == length - 32)
				case .pong(let payload):
					#expect(type == .ping && length >= 8)
					#expect(derpArray(payload.span) == Array(0..<8))
				case .ignore:
					#expect(type != .recvPacket || length < 32)
					#expect(type != .ping || length < 8)
				}
			}
		}
	}
}

extension PacketTests {
	@Test("An owned receive handoff survives input reuse and preserves copy-on-write isolation")
	func ownedHandoff() throws {
		let source = NodePublicKey(bytes: .init(repeating: 9))
		var input = ByteBuffer()
		let payload: [UInt8] = [1, 2, 3]
		try Codec.encode(
			type: .recvPacket,
			body: source.bytes.bytes,
			extraPayload: payload.span.bytes,
			to: &input
		)
		let frame = try #require(try Codec.decode(from: &input))
		guard case .packet(let packet) = PacketCodec.receive(frame) else {
			Issue.record("expected packet")
			return
		}
		var owned = packet.payloadBuffer
		input.clear()
		input.writeRepeatingByte(0xff, count: 100)
		#expect(Array(owned.readableBytesView) == payload)
		owned.setInteger(UInt8(7), at: owned.readerIndex)
		#expect(packet.payload[0] == 1)
		#expect(owned.getInteger(at: owned.readerIndex, as: UInt8.self) == 7)
	}
}
