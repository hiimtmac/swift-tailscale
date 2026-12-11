// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import CryptoPrimitives
import NIOCore
import NIOEmbedded
import Noise
import Testing

@testable import Control

@Suite("Control Noise to HTTP/2 adapter")
struct ControlNoiseHandlerTests {
	static let key = InlineArray<32, UInt8>(repeating: 19)
	static let frame = ByteBuffer(bytes: [0, 0, 0, 4, 0, 0, 0, 0, 0])

	static func channel() async throws -> NIOAsyncTestingChannel {
		let channel = NIOAsyncTestingChannel()
		try await channel.testingEventLoop.executeInContext {
			try channel.pipeline.syncOperations.addHandler(
				ControlNoiseHandler(
					tx: ControlRecordCodec(cipher: ChaCha20Poly1305(key: key)),
					rx: ControlRecordCodec(cipher: ChaCha20Poly1305(key: key))
				)
			)
		}
		try await channel.connect(to: SocketAddress(ipAddress: "127.0.0.1", port: 1))
		return channel
	}

	@Test(
		"Challenge and HTTP/2 survive records and byte-by-byte socket reads",
		arguments: [false, true]
	)
	func framing(challenge: Bool) async throws {
		let channel = try await Self.channel()
		var plaintext = ByteBuffer()
		if challenge {
			plaintext.writeBytes([255, 255, 255, 84, 83, 0, 0, 0, 4])
			plaintext.writeString("null")
		}
		plaintext.writeImmutableBuffer(Self.frame)
		var server = ControlRecordCodec<ControlTx>(cipher: ChaCha20Poly1305(key: Self.key))
		var wire = ByteBuffer()
		while let part = plaintext.readSlice(length: min(3, plaintext.readableBytes)),
			part.readableBytes > 0
		{
			try server.encode(part.readableBytesUInt8Span, into: &wire)
		}
		for byte in wire.readableBytesView { try await channel.writeInbound(ByteBuffer(bytes: [byte])) }
		var received = ByteBuffer()
		while let part = try await channel.readInbound(as: ByteBuffer.self) {
			received.writeImmutableBuffer(part)
		}
		#expect(received == Self.frame)
		try await channel.close()
	}

	@Test("Outbound HTTP/2 bytes are authenticated records")
	func writes() async throws {
		let channel = try await Self.channel()
		try await channel.writeOutbound(Self.frame)
		var wire = try #require(try await channel.readOutbound(as: ByteBuffer.self))
		var server = ControlRecordCodec<ControlRx>(cipher: ChaCha20Poly1305(key: Self.key))
		#expect(try server.decode(from: &wire) == Self.frame)
		// Complete the server prefix before a clean close.
		var tx = ControlRecordCodec<ControlTx>(cipher: ChaCha20Poly1305(key: Self.key))
		var inbound = ByteBuffer()
		try tx.encode(Self.frame.readableBytesUInt8Span, into: &inbound)
		try await channel.writeInbound(inbound)
		try await channel.close()
	}

	@Test("Malformed JSON and failed authentication close the stream", arguments: [false, true])
	func malformed(corrupt: Bool) async throws {
		let channel = try await Self.channel()
		var plain = ByteBuffer(bytes: [255, 255, 255, 84, 83, 0, 0, 0, 2])
		plain.writeString("[]")
		var tx = ControlRecordCodec<ControlTx>(cipher: ChaCha20Poly1305(key: Self.key))
		var wire = ByteBuffer()
		try tx.encode(plain.readableBytesUInt8Span, into: &wire)
		if corrupt { wire.setInteger(UInt8(0), at: wire.writerIndex - 1) }
		await #expect(throws: corrupt ? RegistrationError.noise : .invalidChallenge) {
			try await channel.writeInbound(wire)
		}
		#expect(!channel.isActive)
		// Embedded close marks the channel inactive before deferred handler removal.
		// Drain the test event loop so its queued cleanup releases the pipeline.
		_ = try await channel.finish(acceptAlreadyClosed: true)
	}

	@Test("EOF during the early payload is a terminal error")
	func truncated() async throws {
		let channel = try await Self.channel()
		var tx = ControlRecordCodec<ControlTx>(cipher: ChaCha20Poly1305(key: Self.key))
		var wire = ByteBuffer()
		try tx.encode([UInt8(255), 255, 255].span, into: &wire)
		try await channel.writeInbound(wire)
		try await channel.close()
		await #expect(throws: RegistrationError.invalidResponse) {
			try await channel.throwIfErrorCaught()
		}
	}
}
