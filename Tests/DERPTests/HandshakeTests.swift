// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// New tests: pinned ts_derp v0.6.1 contains no handshake tests.

import Keys
import NIOCore
import Testing

@testable import DERP

@Suite("DERP client handshake (new Go-policy tests)")
struct HandshakeTests {
	@Test("greeting boundaries, extensions and incremental input")
	func greeting() throws {
		for length in [40, 41, 1024] {
			var state = try ClientHandshake(keyPair: NodeKeyPair(bytes: InlineArray(repeating: 1)))
			var input = greetingFrame(length: length)
			let complete = input
			input.moveWriterIndex(to: 4)
			#expect(try !state.receiveServerKey(from: &input))
			#expect(input.readerIndex == 0)
			input = complete
			#expect(try state.receiveServerKey(from: &input))
			#expect(input.readableBytes == 0)
			#expect(state.canSend == false)
		}
	}

	@Test("invalid greeting fails from its header, before buffering a body")
	func greetingHeader() throws {
		for (type, length) in [(UInt8(1), UInt32(39)), (1, 1025), (1, .max), (2, 40)] {
			var state = try ClientHandshake(keyPair: NodeKeyPair(bytes: InlineArray(repeating: 1)))
			var input = ByteBuffer(bytes: [type])
			input.writeInteger(length, endianness: .big)
			#expect(throws: HandshakeError.invalidGreeting) { try state.receiveServerKey(from: &input) }
			#expect(state.phase == .failed)
			#expect(input.readerIndex == 0)
		}
	}

	// Go c896e0c, derp: TestClientLowOrderServerKey.
	@Test("A low-order server key fails before the client can send its identity", arguments: [UInt8(0), 1])
	func lowOrderGreeting(firstByte: UInt8) throws {
		var state = try ClientHandshake(keyPair: NodeKeyPair(bytes: InlineArray(repeating: 1)))
		var input = greetingFrame()
		for offset in 0..<32 { input.setInteger(offset == 0 ? firstByte : 0, at: 13 + offset) }
		#expect(throws: HandshakeError.invalidGreeting) { try state.receiveServerKey(from: &input) }
		#expect(state.phase == .failed)
		#expect(state.serverKey == nil)
		var clientInfo = ByteBuffer()
		#expect(throws: HandshakeError.invalidState) { try state.makeClientInfo(to: &clientInfo) }
		#expect(clientInfo.readableBytes == 0)
	}

	@Test("wrong magic and EOF are terminal")
	func greetingFailures() throws {
		for length in 0..<45 {
			var state = try ClientHandshake(keyPair: NodeKeyPair(bytes: InlineArray(repeating: 1)))
			var input = greetingFrame()
			input.moveWriterIndex(to: length)
			#expect(throws: HandshakeError.self) { try state.receiveServerKey(from: &input, atEOF: true) }
			#expect(state.phase == .failed)
		}
		var state = try ClientHandshake(keyPair: NodeKeyPair(bytes: InlineArray(repeating: 1)))
		var input = greetingFrame()
		input.setInteger(UInt8(0), at: 5)
		#expect(throws: HandshakeError.invalidGreeting) { try state.receiveServerKey(from: &input) }
		#expect(throws: HandshakeError.invalidState) { try state.receiveServerKey(from: &input) }
	}

	@Test("out-of-order operations cannot advance the handshake")
	func ordering() throws {
		var state = try ClientHandshake(keyPair: NodeKeyPair(bytes: InlineArray(repeating: 1)))
		#expect(throws: HandshakeError.invalidState) { try state.clientInfoSent() }
		#expect(state.phase == .failed)
		#expect(state.canSend == false)
		#expect(state.serverInfo == nil)
	}
}

func greetingFrame(length: Int = 40) -> ByteBuffer {
	var buffer = ByteBuffer(bytes: [1])
	buffer.writeInteger(UInt32(length), endianness: .big)
	buffer.writeBytes("DERP🔑".utf8)
	buffer.writeRepeatingByte(9, count: 32)
	if length > 40 { buffer.writeRepeatingByte(0xab, count: length - 40) }
	return buffer
}
