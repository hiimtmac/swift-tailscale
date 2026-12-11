// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// New Go/Rust differential tests. All key bytes below are public test material.

import Keys
import NIOCore
import Testing

@testable import DERP

@Suite("DERP authenticated box (new Rust/Go vectors)")
struct NaClBoxTests {
	@Test("both directions match Rust and Go byte for byte")
	func vectors() throws {
		let alice = try NodePrivateKey(bytes: InlineArray(repeating: 1))
		let bob = try NodePrivateKey(bytes: InlineArray(repeating: 2))
		for row in handshakeVectors {
			#expect(derpArray(alice.publicKey.bytes) == row.alice)
			#expect(derpArray(bob.publicKey.bytes) == row.bob)
			let encrypted = try NaClBox.seal(
				row.message.span,
				nonce: row.nonce,
				peer: row.bobKey,
				key: alice
			)
			#expect(encrypted == row.ciphertext)
			#expect(
				try NaClBox.open(encrypted.span, nonce: row.nonce, peer: row.aliceKey, key: bob)
					== row.message
			)
		}
	}

	@Test("every tag/ciphertext byte altered, wrong keys and nonce reject")
	func authenticationFailures() throws {
		let bob = try NodePrivateKey(bytes: InlineArray(repeating: 2))
		let wrong = try NodePrivateKey(bytes: InlineArray(repeating: 3))
		let row = handshakeVectors[3]
		for i in row.ciphertext.indices {
			var altered = row.ciphertext
			altered[i] ^= 1
			#expect(throws: HandshakeError.authenticationFailed) {
				try NaClBox.open(altered.span, nonce: row.nonce, peer: row.aliceKey, key: bob)
			}
		}
		#expect(throws: HandshakeError.authenticationFailed) {
			try NaClBox.open(row.ciphertext.span, nonce: row.nonce, peer: row.aliceKey, key: wrong)
		}
		#expect(throws: HandshakeError.authenticationFailed) {
			try NaClBox.open(
				row.ciphertext.span,
				nonce: InlineArray(repeating: 0),
				peer: row.aliceKey,
				key: bob
			)
		}
		let zero = DerpServerPublicKey(bytes: InlineArray(repeating: 0))
		// This follows Go/Rust NaCl acceptance. A box made with another
		// agreement key still fails authentication, including for a low-order peer.
		#expect(
			try NaClBox.seal(row.message.span, nonce: row.nonce, peer: zero, key: bob).count
				== row.message.count + 16
		)
		#expect(throws: HandshakeError.authenticationFailed) {
			try NaClBox.open(row.ciphertext.span, nonce: row.nonce, peer: zero, key: bob)
		}
	}

	@Test("sending readiness, authentication and trailing input are distinct")
	func progression() throws {
		let row = handshakeVectors[Int.bitWidth == 64 ? 4 : 3]
		var state = try ClientHandshake.preparedHandshake(row)
		#expect(state.canSend == true)
		#expect(state.serverInfo == nil)
		var input = row.serverInfoFrame()
		input.writeBytes([6, 0, 0, 0, 0])
		let info = try #require(try state.receiveServerInfo(from: &input))
		#expect(info.version == (Int.bitWidth == 64 ? 99 : 2))
		#expect(Int64(info.tokenBucketBytesPerSecond) == (Int.bitWidth == 64 ? 2_147_483_648 : 65_536))
		#expect(info.tokenBucketBytesBurst == (Int.bitWidth == 64 ? -4 : 131_072))
		#expect(state.phase == .authenticated)
		#expect(state.canSend == true)
		#expect(state.serverInfo == info)
		#expect(input.readableBytes == 5)
		#expect(try Codec.decode(from: &input)?.header.type == .keepAlive)
		input = row.serverInfoFrame()
		#expect(try state.receiveServerInfo(from: &input) == info)
		#expect(state.canSend == true)
		#expect(state.serverInfo == info)
	}

	@Test("client info uses fresh nonces and is decryptable by the server")
	func clientInfo() throws {
		let row = handshakeVectors[3]
		let server = try NodePrivateKey(bytes: InlineArray(repeating: 1))
		let client = try NodeKeyPair(bytes: InlineArray(repeating: 2))
		let clientPublic = DerpServerPublicKey(bytes: client.publicKey.copyBytes())
		var previous: [UInt8] = []
		for _ in 0..<8 {
			var state = ClientHandshake(keyPair: client.clone())
			var greeting = row.serverGreeting()
			#expect(try state.receiveServerKey(from: &greeting))
			var output = ByteBuffer()
			try state.makeClientInfo(to: &output)
			#expect(state.canSend == false)
			#expect(state.phase == .clientInfoPending)
			let frame = try #require(try Codec.decode(from: &output))
			#expect(frame.header.type == .clientInfo)
			#expect(derpArray(frame.body.extracting(..<32)) == row.bob)
			let nonce: NaClBox.Nonce = InlineArray { frame.body[32 + $0] }
			#expect(derpArray(nonce.span) != previous)
			previous = derpArray(nonce.span)
			let json = try NaClBox.open(
				frame.body.extracting(56...),
				nonce: nonce,
				peer: clientPublic,
				key: server
			)
			#expect(String(decoding: json, as: UTF8.self) == #"{"CanAckPings":false,"version":2}"#)
			try state.clientInfoSent()
			#expect(state.canSend == true)
			state.fail()
			#expect(state.canSend == false)
		}
	}

	@Test("all partial frame/nonce/tag/ciphertext boundaries fail at EOF")
	func truncated() throws {
		let row = handshakeVectors[3]
		let complete = row.serverInfoFrame()
		for length in 0..<complete.readableBytes {
			var state = try ClientHandshake.preparedHandshake(row)
			var input = complete
			input.moveWriterIndex(to: length)
			#expect(try state.receiveServerInfo(from: &input) == nil)
			#expect(input.readerIndex == 0)
			#expect(state.canSend == true)
			#expect(throws: HandshakeError.self) {
				try state.receiveServerInfo(from: &input, atEOF: true)
			}
			#expect(state.phase == .failed)
			#expect(state.serverInfo == nil)
		}
		for length in 0..<40 {
			var state = try ClientHandshake.preparedHandshake(row)
			var input = ByteBuffer(bytes: [3])
			input.writeInteger(UInt32(length))
			input.writeRepeatingByte(0, count: length)
			#expect(throws: HandshakeError.invalidServerInfo) {
				try state.receiveServerInfo(from: &input)
			}
			#expect(state.phase == .failed)
		}
	}

	@Test("authenticated malformed JSON and altered tags publish no server info")
	func malformed() throws {
		for index in 7..<10 {
			let row = handshakeVectors[index]
			var state = try ClientHandshake.preparedHandshake(row)
			var input = row.serverInfoFrame()
			#expect(throws: HandshakeError.invalidJSON) { try state.receiveServerInfo(from: &input) }
			#expect(state.serverInfo == nil)
			#expect(state.canSend == false)
		}
		let row = handshakeVectors[3]
		var state = try ClientHandshake.preparedHandshake(row)
		var input = row.serverInfoFrame()
		input.setInteger(UInt8(row.ciphertext[0] ^ 1), at: 29)
		#expect(throws: HandshakeError.authenticationFailed) {
			try state.receiveServerInfo(from: &input)
		}
		#expect(state.serverInfo == nil)
	}
}

extension ClientHandshake {
	static func preparedHandshake(_ row: HandshakeVector) throws -> ClientHandshake {
		var state = try ClientHandshake(keyPair: NodeKeyPair(bytes: InlineArray(repeating: 2)))
		var greeting = row.serverGreeting()
		#expect(try state.receiveServerKey(from: &greeting))
		var output = ByteBuffer()
		try state.makeClientInfo(to: &output)
		try state.clientInfoSent()
		return state
	}
}

extension HandshakeVector {
	func serverGreeting() -> ByteBuffer {
		var buffer = ByteBuffer(bytes: [1, 0, 0, 0, 40])
		buffer.writeBytes("DERP🔑".utf8)
		buffer.writeBytes(self.alice)
		return buffer
	}
}

extension HandshakeVector {
	func serverInfoFrame() -> ByteBuffer {
		var buffer = ByteBuffer(bytes: [3])
		buffer.writeInteger(UInt32(24 + self.ciphertext.count))
		buffer.writeBytes(self.nonce.span.bytes)
		buffer.writeBytes(self.ciphertext)
		return buffer
	}
}
