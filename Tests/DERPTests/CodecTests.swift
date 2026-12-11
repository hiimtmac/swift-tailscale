// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Behavior coverage for tailscale-rs v0.6.1 ts_derp/src/frame/{codec,raw,header}.rs.
// The pinned crate contains no tests to port; these are new tests, not upstream paths.

import DERP
import NIOCore
import Testing

func derpArray(_ bytes: Span<UInt8>) -> [UInt8] {
	bytes.indices.map { bytes[$0] }
}

@Suite("DERP frame codec")
struct CodecTests {
	@Test("Five-byte header uses network byte order")
	func header() throws {
		let body = [UInt8](repeating: 0xab, count: 258)
		var buffer = ByteBuffer()
		try Codec.encode(type: .sendPacket, body: body.span.bytes, to: &buffer)
		#expect(Array(buffer.readableBytesView.prefix(5)) == [4, 0, 0, 1, 2])
		let frame = try #require(try Codec.decode(from: &buffer))
		#expect(frame.header.type == .sendPacket)
		#expect(frame.header.length == 258)
		#expect(frame.body.count == 258)
		#expect(buffer.readableBytes == 0)
	}

	@Test("Every header/body split leaves incomplete input untouched", arguments: 0..<13)
	func partialInput(split: Int) throws {
		let wire: [UInt8] = [0x12, 0, 0, 0, 8, 1, 2, 3, 4, 5, 6, 7, 8]
		var buffer = ByteBuffer(bytes: [0xff, 0xff])
		buffer.moveReaderIndex(forwardBy: 2)
		buffer.writeBytes(wire.prefix(split))
		let before = buffer
		#expect(try Codec.decode(from: &buffer) == nil)
		#expect(buffer.readerIndex == before.readerIndex)
		#expect(buffer == before)
		buffer.writeBytes(wire.dropFirst(split))
		let frame = try #require(try Codec.decode(from: &buffer))
		#expect(frame.header.type == .ping)
		#expect(derpArray(frame.body) == Array(wire.dropFirst(5)))
		#expect(buffer.readableBytes == 0)
	}

	@Test("Coalesced frames are returned one at a time; trailing partial header remains")
	func coalesced() throws {
		var buffer = ByteBuffer(bytes: [6, 0, 0, 0, 0, 0x14, 0, 0, 0, 2, 65, 66, 0x12, 0])
		let first = try #require(try Codec.decode(from: &buffer))
		#expect(first.header.type == .keepAlive)
		#expect(first.body.count == 0)
		let second = try #require(try Codec.decode(from: &buffer))
		#expect(second.header.type == .health)
		#expect(derpArray(second.body) == [65, 66])
		#expect(try Codec.decode(from: &buffer) == nil)
		#expect(Array(buffer.readableBytesView) == [0x12, 0])
	}

	@Test("Separate body and payload append to an existing output")
	func extraPayload() throws {
		let key = [UInt8](repeating: 0x42, count: 32)
		let payload: [UInt8] = [9, 8, 7]
		var buffer = ByteBuffer(bytes: [0xff])
		try Codec.encode(
			type: .sendPacket,
			body: key.span.bytes,
			extraPayload: payload.span.bytes,
			to: &buffer
		)
		#expect(buffer.readInteger(as: UInt8.self) == 0xff)
		let frame = try #require(try Codec.decode(from: &buffer))
		#expect(frame.header.length == 35)
		#expect(derpArray(frame.body) == key + payload)
	}

	@Test("Decoded bytes survive source mutation and buffer reuse")
	func retainedBody() throws {
		var buffer = ByteBuffer(bytes: [0x14, 0, 0, 0, 3, 1, 2, 3])
		let frame = try #require(try Codec.decode(from: &buffer))
		buffer.clear()
		buffer.writeBytes([UInt8](repeating: 0xff, count: 100))
		#expect(derpArray(frame.body) == [1, 2, 3])
		var encoded = ByteBuffer()
		try Codec.encode(type: frame.header.type, body: frame.body.bytes, to: &encoded)
		#expect(Array(encoded.readableBytesView) == [0x14, 0, 0, 0, 3, 1, 2, 3])
	}

	@Test("Encoding preserves a shared output and its reader index", arguments: [0, 258, 65_537])
	func sharedOutput(bodyLength: Int) throws {
		var buffer = ByteBuffer(bytes: [0xaa, 0xbb, 0xcc])
		buffer.moveReaderIndex(forwardBy: 1)
		let snapshot = buffer
		let body = [UInt8](repeating: 0x42, count: bodyLength)
		let type = FrameType(rawValue: 0xfe)
		try Codec.encode(type: type, body: body.span.bytes, to: &buffer)
		#expect(Array(snapshot.readableBytesView) == [0xbb, 0xcc])
		#expect(snapshot.writerIndex == 3)
		#expect(buffer.readerIndex == 1)
		#expect(buffer.readInteger(as: UInt16.self) == 0xbbcc)
		let frame = try #require(try Codec.decode(from: &buffer))
		#expect(frame.header.type == type)
		#expect(Int(frame.header.length) == bodyLength)
		#expect(derpArray(frame.body) == body)
		#expect(buffer.readableBytes == 0)
	}

	@Test("Encoding a shared slice preserves aliased inputs", arguments: [0, 64, 4096])
	func sharedSlice(spareCapacity: Int) throws {
		let storage = ByteBuffer(bytes: [0xff, 0xaa, 0xbb, 0xcc, 0xdd])
		var output = try #require(storage.getSlice(at: 1, length: 4))
		output.reserveCapacity(minimumWritableBytes: spareCapacity)
		output.moveReaderIndex(forwardBy: 1)
		let snapshot = output
		try Codec.encode(
			type: .sendPacket,
			body: snapshot.readableBytesSpan.extracting(..<1),
			extraPayload: snapshot.readableBytesSpan.extracting(1...),
			to: &output
		)
		#expect(Array(storage.readableBytesView) == [0xff, 0xaa, 0xbb, 0xcc, 0xdd])
		#expect(Array(snapshot.readableBytesView) == [0xbb, 0xcc, 0xdd])
		#expect(snapshot.readerIndex == 1)
		#expect(snapshot.writerIndex == 4)
		#expect(output.readerIndex == 1)
		output.moveReaderIndex(forwardBy: 3)
		let frame = try #require(try Codec.decode(from: &output))
		#expect(frame.header.type == .sendPacket)
		#expect(frame.header.length == 3)
		#expect(derpArray(frame.body) == [0xbb, 0xcc, 0xdd])
		#expect(output.readableBytes == 0)
	}

	@Test("Empty body and separate payload encode independently", arguments: [0, 1, 258])
	func emptyBody(payloadLength: Int) throws {
		let payload = [UInt8](repeating: 0x7e, count: payloadLength)
		var output = ByteBuffer()
		try Codec.encode(type: .health, body: RawSpan(), extraPayload: payload.span.bytes, to: &output)
		let frame = try #require(try Codec.decode(from: &output))
		#expect(frame.header.type == .health)
		#expect(Int(frame.header.length) == payloadLength)
		#expect(derpArray(frame.body) == payload)
		#expect(output.readableBytes == 0)
	}

	@Test("Codec does not validate message-specific body structure")
	func opaqueBody() throws {
		var buffer = ByteBuffer(bytes: [0x12, 0, 0, 0, 0])
		let frame = try #require(try Codec.decode(from: &buffer))
		#expect(frame.header.type == .ping)
		#expect(frame.body.count == 0)
	}
}
