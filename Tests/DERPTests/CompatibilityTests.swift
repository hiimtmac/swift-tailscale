// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Go frame limits and unknown-type policy (D1); see `Sources/DERP/DERP.docc/DERPFraming.md`.

import DERP
import NIOCore
import Testing

@Suite("DERP Go framing compatibility")
struct CompatibilityTests {
	@Test(
		"Every type byte, including unknown extensions, round trips",
		arguments: UInt8.min...UInt8.max
	)
	func openTypes(type: UInt8) throws {
		let body: [UInt8] = [1, 2, 3]
		var wire = ByteBuffer()
		try Codec.encode(type: FrameType(rawValue: type), body: body.span.bytes, to: &wire)
		try Codec.encode(type: .keepAlive, body: RawSpan(), to: &wire)
		let frame = try #require(try Codec.decode(from: &wire))
		#expect(frame.header.type.rawValue == type)
		#expect(derpArray(frame.body) == body)
		let following = try #require(try Codec.decode(from: &wire))
		#expect(following.header.type == .keepAlive)
		#expect(wire.readableBytes == 0)
	}

	@Test(
		"Maximum packet plus peer key fits; receive limit includes the body prefix",
		arguments: [65_536, 65_568, 1_048_576]
	)
	func receiveBoundary(length: Int) throws {
		var wire = ByteBuffer()
		wire.writeInteger(UInt8(5))
		wire.writeInteger(UInt32(length))
		wire.writeRepeatingByte(0xa5, count: length)
		let frame = try #require(try Codec.decode(from: &wire))
		#expect(frame.body.count == length)
		#expect(frame.body[0] == 0xa5)
		#expect(frame.body[length - 1] == 0xa5)
		#expect(wire.readableBytes == 0)
	}

	@Test(
		"Oversized headers are rejected before waiting for their body",
		arguments: [UInt32(1_048_577), UInt32.max]
	)
	func oversizedReceive(length: UInt32) {
		var wire = ByteBuffer(bytes: [0xff])
		wire.writeInteger(length)
		let before = wire
		#expect(throws: FrameError.frameTooLarge(length: UInt64(length), maximum: 1 << 20)) {
			try Codec.decode(from: &wire)
		}
		#expect(wire.readerIndex == before.readerIndex)
		#expect(wire == before)
	}

	@Test("Write limit includes separate payload; rejection leaves output untouched")
	func writeLimit() throws {
		let body = [UInt8](repeating: 0x41, count: 10 << 20)
		let extra: [UInt8] = [0x42]
		var wire = ByteBuffer(bytes: [0xaa])
		#expect(throws: FrameError.frameTooLarge(length: (10 << 20) + 1, maximum: 10 << 20)) {
			try Codec.encode(
				type: .health,
				body: body.span.bytes,
				extraPayload: extra.span.bytes,
				to: &wire
			)
		}
		#expect(Array(wire.readableBytesView) == [0xaa])
		try Codec.encode(type: .health, body: body.span.bytes, to: &wire)
		#expect(wire.readableBytes == 1 + 5 + (10 << 20))
		#expect(wire.getInteger(at: 2, as: UInt32.self) == 10 << 20)
	}

	@Test("EOF distinguishes an empty stream from a truncated frame", arguments: 0..<13)
	func eof(length: Int) throws {
		let complete: [UInt8] = [0x12, 0, 0, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8]
		var wire = ByteBuffer(bytes: complete.prefix(length))
		if length == 0 {
			#expect(try Codec.decode(from: &wire, atEOF: true) == nil)
		} else {
			#expect(throws: FrameError.incompleteFrame) {
				try Codec.decode(from: &wire, atEOF: true)
			}
			#expect(wire.readerIndex == 0)
		}
	}

	@Test("EOF still yields complete frames before reporting a trailing truncation")
	func completeAtEOF() throws {
		var wire = ByteBuffer(bytes: [6, 0, 0, 0, 0, 0x12])
		#expect(try Codec.decode(from: &wire, atEOF: true) != nil)
		#expect(throws: FrameError.incompleteFrame) {
			try Codec.decode(from: &wire, atEOF: true)
		}
		#expect(wire.readableBytes == 1)
	}
}
