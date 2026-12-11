// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import CryptoPrimitives
import Keys
import NIOCore
import NIOEmbedded
import Testing

@testable import Noise

@Suite("TS2021 hostile input and stream boundaries")
struct ControlNoiseSafetyTests {
	@Test(
		"Invalid types and lengths fail from the header and close the receiver",
		arguments: [
			[UInt8](arrayLiteral: 0, 0, 16), [1, 0, 16], [2, 0, 48], [3, 0, 0],
			[255, 0, 16], [4, 0, 0], [4, 0, 15], [4, 15, 254], [4, 255, 255],
		]
	)
	func invalidHeader(_ bytes: [UInt8]) {
		var rx = ControlRecordCodec<ControlRx>(key: InlineArray(repeating: 7), nonce: 0)
		var source = ByteBuffer(bytes: bytes)
		let expected: ControlNoiseError = bytes[0] == 4 ? .invalidLength : .invalidHeader
		#expect(throws: expected) { try rx.decode(from: &source) }
		#expect(throws: ControlNoiseError.closed) { try rx.decode(from: &source) }
	}

	@Test("Corruption and replay never publish plaintext and poison the receiver")
	func authentication() throws {
		for offset in 3..<24 {
			var tx = ControlRecordCodec<ControlTx>(key: InlineArray(repeating: 7), nonce: 0)
			var rx = ControlRecordCodec<ControlRx>(key: InlineArray(repeating: 7), nonce: 0)
			var wire = ByteBuffer()
			try tx.encode(Array("hello".utf8).span, into: &wire)
			var corrupt = wire
			corrupt.setInteger(corrupt.getInteger(at: offset, as: UInt8.self)! ^ 1, at: offset)
			#expect(throws: ControlNoiseError.authenticationFailed) { try rx.decode(from: &corrupt) }
			#expect(throws: ControlNoiseError.closed) { try rx.decode(from: &wire) }
		}
		var tx = ControlRecordCodec<ControlTx>(key: InlineArray(repeating: 7), nonce: 0)
		var rx = ControlRecordCodec<ControlRx>(key: InlineArray(repeating: 7), nonce: 0)
		var wire = ByteBuffer()
		try tx.encode(Array("hello".utf8).span, into: &wire)
		var replay = wire
		#expect(try rx.decode(from: &wire) == ByteBuffer(string: "hello"))
		#expect(throws: ControlNoiseError.authenticationFailed) { try rx.decode(from: &replay) }
	}

	@Test("Nonce exhaustion is a typed terminal error, never a wrap or trap")
	func exhaustion() throws {
		var tx = ControlRecordCodec<ControlTx>(key: InlineArray(repeating: 7), nonce: .max - 1)
		var rx = ControlRecordCodec<ControlRx>(key: InlineArray(repeating: 7), nonce: .max - 1)
		var wire = ByteBuffer()
		try tx.encode([UInt8(42)].span, into: &wire)
		var duplicate = wire
		#expect(try rx.decode(from: &wire) == ByteBuffer(bytes: [42]))
		#expect(throws: ControlNoiseError.nonceExhausted) { try rx.decode(from: &duplicate) }
		#expect(throws: ControlNoiseError.nonceExhausted) {
			try tx.encode([UInt8(42)].span, into: &wire)
		}
		#expect(throws: ControlNoiseError.closed) { try tx.encode(Span(), into: &wire) }
	}

	@Test("Empty writes emit nothing; valid empty records still consume a nonce")
	func empty() throws {
		var tx = ControlRecordCodec<ControlTx>(key: InlineArray(repeating: 7), nonce: 0)
		var wire = ByteBuffer()
		try tx.encode(Span(), into: &wire)
		#expect(wire.readableBytes == 0)
		let cipher = ChaCha20Poly1305(key: InlineArray(repeating: 7))
		var empty = MutableSpan<UInt8>()
		let tag = try cipher.seal(
			nonce: InlineArray(repeating: 0),
			authenticating: Span(),
			inPlace: &empty
		)
		wire.writeBytes([4, 0, 16])
		wire.writeBytes(tag.span.bytes)
		var rx = ControlRecordCodec<ControlRx>(key: InlineArray(repeating: 7), nonce: 0)
		#expect(try rx.decode(from: &wire) == ByteBuffer())
		var second = ControlRecordCodec<ControlTx>(key: InlineArray(repeating: 7), nonce: 1)
		try second.encode([UInt8(42)].span, into: &wire)
		#expect(try rx.decode(from: &wire) == ByteBuffer(bytes: [42]))
	}

	@Test("Truncated EOF fails at every split; clean EOF succeeds")
	func eof() throws {
		var tx = ControlRecordCodec<ControlTx>(key: InlineArray(repeating: 7), nonce: 0)
		var wire = ByteBuffer()
		try tx.encode(Array("hello".utf8).span, into: &wire)
		for length in 1..<wire.readableBytes {
			var rx = ControlRecordCodec<ControlRx>(key: InlineArray(repeating: 7), nonce: 0)
			var partial = wire.getSlice(at: 0, length: length)!
			#expect(throws: ControlNoiseError.incompleteFrame) {
				try rx.decode(from: &partial, atEOF: true)
			}
		}
		var rx = ControlRecordCodec<ControlRx>(key: InlineArray(repeating: 7), nonce: 0)
		var empty = ByteBuffer()
		#expect(try rx.decode(from: &empty, atEOF: true) == nil)
	}

	@Test("Chunk limits, nonzero reader indices, retained plaintext and buffer reuse")
	func chunks() throws {
		let payload = (0..<16384).map { UInt8(truncatingIfNeeded: $0) }
		var tx = ControlRecordCodec<ControlTx>(key: InlineArray(repeating: 7), nonce: 255)
		var rx = ControlRecordCodec<ControlRx>(key: InlineArray(repeating: 7), nonce: 255)
		var wire = ByteBuffer(bytes: [99])
		wire.moveReaderIndex(forwardBy: 1)
		try tx.encode(payload.span, into: &wire)
		#expect(wire.readableBytes == payload.count + 5 * 19)
		var decoded = ByteBuffer()
		while let part = try rx.decode(from: &wire) {
			#expect(part.readableBytes <= 4077)
			decoded.writeImmutableBuffer(part)
		}
		wire.clear()
		wire.writeRepeatingByte(255, count: 16384)
		#expect(decoded == ByteBuffer(bytes: payload))
	}

	@Test("Retained plaintext and ciphertext survive later decoding and buffer reuse")
	func retainedBuffers() throws {
		var tx = ControlRecordCodec<ControlTx>(key: InlineArray(repeating: 7), nonce: 0)
		var rx = ControlRecordCodec<ControlRx>(key: InlineArray(repeating: 7), nonce: 0)
		var wire = ByteBuffer(bytes: [99])
		wire.moveReaderIndex(forwardBy: 1)
		try tx.encode(Array("first".utf8).span, into: &wire)
		try tx.encode(Array("second".utf8).span, into: &wire)
		let ciphertext = wire
		let expectedCiphertext = Array(ciphertext.readableBytesView)
		let first = try #require(try rx.decode(from: &wire))
		let second = try #require(try rx.decode(from: &wire))
		#expect(first == ByteBuffer(string: "first"))
		#expect(second == ByteBuffer(string: "second"))
		#expect(Array(ciphertext.readableBytesView) == expectedCiphertext)
		wire.clear()
		try tx.encode(Array("third".utf8).span, into: &wire)
		#expect(try rx.decode(from: &wire) == ByteBuffer(string: "third"))
		#expect(first == ByteBuffer(string: "first"))
		#expect(second == ByteBuffer(string: "second"))
		#expect(Array(ciphertext.readableBytesView) == expectedCiphertext)
	}

	@Test("Encoding preserves an existing prefix and aliased plaintext at a nonzero reader index")
	func appendToSharedBuffer() throws {
		var wire = ByteBuffer(bytes: [99])
		wire.writeString("prefix and plaintext")
		wire.moveReaderIndex(forwardBy: 1)
		let input = wire
		let expected = Array(input.readableBytesView)
		var tx = ControlRecordCodec<ControlTx>(key: InlineArray(repeating: 7), nonce: 0)
		try tx.encode(input.readableBytesUInt8Span, into: &wire)
		#expect(Array(input.readableBytesView) == expected)
		#expect(wire.readSlice(length: expected.count) == input)
		var rx = ControlRecordCodec<ControlRx>(key: InlineArray(repeating: 7), nonce: 0)
		#expect(try rx.decode(from: &wire) == input)
		#expect(wire.readableBytes == 0)
	}

	@Test(
		"Async reads distinguish clean EOF from truncation and preserve terminal errors",
		arguments: [0, 1, 2, 3, 18]
	)
	func streamEOF(length: Int) async throws {
		let channel = NIOAsyncTestingChannel()
		let socket = try await channel.eventLoop.submit {
			try NIOAsyncChannel<ByteBuffer, ByteBuffer>(wrappingChannelSynchronously: channel)
		}.get()
		try await socket.executeThenClose { input, _ in
			var reader = ControlNoiseReader(
				codec: ControlRecordCodec<ControlRx>(key: InlineArray(repeating: 7), nonce: 0),
				inbound: input
			)
			var tx = ControlRecordCodec<ControlTx>(key: InlineArray(repeating: 7), nonce: 0)
			var wire = ByteBuffer()
			try tx.encode([UInt8(42)].span, into: &wire)
			try await channel.writeInbound(wire.readSlice(length: length)!)
			try await channel.testingEventLoop.executeInContext {
				channel.pipeline.fireUserInboundEventTriggered(ChannelEvent.inputClosed)
			}
			for _ in 0..<2 {
				if length == 0 {
					#expect(try await reader.read() == nil)
				} else {
					await #expect(throws: ControlNoiseError.incompleteFrame) { try await reader.read() }
				}
			}
		}
	}

	@Test("Cancelled structured child cannot write or read plaintext")
	func cancellation() async throws {
		let channel = NIOAsyncTestingChannel()
		let socket = try await channel.eventLoop.submit {
			try NIOAsyncChannel<ByteBuffer, ByteBuffer>(wrappingChannelSynchronously: channel)
		}.get()
		try await socket.executeThenClose { input, output in
			await withTaskGroup(of: Void.self) { group in
				group.cancelAll()
				group.addTask {
					var reader = ControlNoiseReader(
						codec: ControlRecordCodec<ControlRx>(key: InlineArray(repeating: 7), nonce: 0),
						inbound: input
					)
					var writer = ControlNoiseWriter(
						codec: ControlRecordCodec<ControlTx>(key: InlineArray(repeating: 7), nonce: 0),
						outbound: output
					)
					await #expect(throws: ControlNoiseError.cancelled) { try await reader.read() }
					await #expect(throws: ControlNoiseError.cancelled) {
						try await writer.write(ByteBuffer(string: "secret"))
					}
				}
			}
		}
	}

	@Test("Handshake binds version, machine identity and server key; response plus data is retained")
	func handshake() async throws {
		let channel = NIOAsyncTestingChannel()
		let socket = try await channel.eventLoop.submit {
			try NIOAsyncChannel<ByteBuffer, ByteBuffer>(wrappingChannelSynchronously: channel)
		}.get()
		try await socket.executeThenClose { input, output in
			let server = try MachinePrivateKey(bytes: InlineArray(repeating: 9))
			let clientKey = try MachinePrivateKey(bytes: InlineArray(repeating: 7))
			let identity = clientKey.publicKey
			let client = try ControlNoiseHandshake(
				machineKey: clientKey,
				controlKey: server.publicKey,
				version: 130
			)
			var initBytes = client.initiation
			#expect((0..<5).map { initBytes[$0] } == [0, 130, 1, 0, 96])
			let received: ReceivedHandshake<Machine>
			do {
				var bytes = initBytes.mutableSpan
				var payload = bytes._mutatingExtracting(5...)
				received = try ReceivedHandshake(
					pattern: .ik,
					packet: &payload,
					prologue: Array("Tailscale Control Protocol v130".utf8).span,
					staticKey: server
				)
			}
			#expect(received.peerStaticKey == identity)
			var response = InlineArray<48, UInt8>(repeating: 0)
			let session: Session
			do {
				var bytes = response.mutableSpan
				session = try received.finish(output: &bytes)
			}
			var wire = ByteBuffer(bytes: [2, 0, 48])
			wire.writeBytes(response.span.bytes)
			var codecs = session.withDirectionalKeys { initiator, responder, _ in
				ControlTestCodecs(
					tx: ControlRecordCodec(cipher: responder),
					rx: ControlRecordCodec(cipher: initiator)
				)
			}
			try codecs.tx.encode(Array("server first".utf8).span, into: &wire)
			for _ in 0..<4 { try await channel.writeInbound(wire.readSlice(length: 1)!) }
			try await channel.writeInbound(wire)
			let connection = try await client.complete(
				inbound: input,
				outbound: output,
				machineKey: clientKey
			)
			try await connection.withStreams { reader, writer in
				var reader = consume reader
				var writer = consume writer
				async let sent: Void = writer.write(ByteBuffer(string: "client reply"))
				let received = try await reader.read()
				try await sent
				#expect(received == ByteBuffer(string: "server first"))
			}
			var reply = try await channel.waitForOutboundWrite(as: ByteBuffer.self)
			#expect(try codecs.rx.decode(from: &reply) == ByteBuffer(string: "client reply"))
		}
	}

	@Test(
		"Wrong prologue or server identity cannot authenticate the initiation",
		arguments: [false, true]
	)
	func initiationAuthentication(wrongKey: Bool) throws {
		let server = try MachinePrivateKey(bytes: InlineArray(repeating: 9))
		let client = try ControlNoiseHandshake(
			machineKey: MachinePrivateKey(bytes: InlineArray(repeating: 7)),
			controlKey: server.publicKey,
			version: 130
		)
		var message = client.initiation
		let receiver = try MachinePrivateKey(bytes: InlineArray(repeating: wrongKey ? 8 : 9))
		let prologue = Array("Tailscale Control Protocol v\(wrongKey ? 130 : 131)".utf8)
		do {
			var bytes = message.mutableSpan
			var payload = bytes._mutatingExtracting(5...)
			_ = try ReceivedHandshake(
				pattern: .ik,
				packet: &payload,
				prologue: prologue.span,
				staticKey: receiver
			)
			Issue.record("Unauthenticated initiation accepted")
		} catch {}
	}

	@Test(
		"Handshake rejects wrong response type, size, key and tag",
		arguments: [0, 1, 2, 3, 50, 51, 52]
	)
	func badResponse(count: Int) throws {
		let server = try MachinePrivateKey(bytes: InlineArray(repeating: 9))
		let machineKey = try MachinePrivateKey(bytes: InlineArray(repeating: 7))
		let client = try ControlNoiseHandshake(
			machineKey: machineKey,
			controlKey: server.publicKey,
			version: 130
		)
		var bytes = [UInt8](repeating: 0, count: count)
		if count >= 3 {
			bytes[0] = 2
			bytes[2] = 48
		}
		do {
			_ = try client.finish(response: bytes.span, machineKey: machineKey)
			Issue.record("Invalid response accepted")
		} catch {}
	}
}

private struct ControlTestCodecs: ~Copyable {
	var tx: ControlRecordCodec<ControlTx>
	var rx: ControlRecordCodec<ControlRx>

	init(
		tx: consuming ControlRecordCodec<ControlTx>,
		rx: consuming ControlRecordCodec<ControlRx>
	) {
		self.tx = tx
		self.rx = rx
	}
}
