// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// New tests: pinned ts_derp v0.6.1 has no client tests.
import DERP
@testable import DERPNative
import Keys
import NIOCore
import NIOEmbedded
import Testing

@Suite("DERP async packet client")
struct ClientTests {
	@Test("Fragmented greeting, early sends, authenticated info, controls and coalesced packets")
	func exchange() async throws {
		let channel = NIOAsyncTestingChannel()
		let socket = try await ClientTests.wrap(channel)
		try await socket.executeThenClose { inbound, outbound in
			let row = handshakeVectors[3]
			let greeting = row.serverGreeting()
			for byte in greeting.readableBytesView {
				try await channel.writeInbound(ByteBuffer(bytes: [byte]))
			}
			var client = try await Client.connect(
				inbound: inbound,
				outbound: outbound,
				keyPair: NodeKeyPair(bytes: InlineArray(repeating: 2))
			)
			var sent = try await channel.waitForOutboundWrite(as: ByteBuffer.self)
			#expect(try Codec.decode(from: &sent)?.header.type == .clientInfo)
			#expect(client.serverInfo == nil)
			let peer = NodePublicKey(bytes: InlineArray(repeating: 9))
			try await client.sender.send(to: peer, packet: ByteBuffer(bytes: [0, 255]))
			sent = try await channel.waitForOutboundWrite(as: ByteBuffer.self)
			#expect(try Codec.decode(from: &sent)?.header.type == .sendPacket)

			var incoming = row.serverInfoFrame()
			// Repeated server info is legal in Go and must be authenticated again.
			incoming.writeImmutableBuffer(row.serverInfoFrame())
			try Codec.encode(type: .keepAlive, body: RawSpan(), to: &incoming)
			try Codec.encode(type: .init(rawValue: 0xff), body: RawSpan(), to: &incoming)
			let ping = ByteBuffer(bytes: Array(0..<10))
			try Codec.encode(type: .ping, body: ping.readableBytesSpan, to: &incoming)
			try incoming.writeImmutableBuffer(ClientTests.packetFrame([0, 255]))
			try incoming.writeImmutableBuffer(ClientTests.packetFrame([]))
			// Split a server-info body, then coalesce the rest of the frames.
			try await channel.writeInbound(incoming.readSlice(length: 11)!)
			try await channel.writeInbound(incoming)
			let first = try await client.receive()
			#expect(first.source == peer)
			#expect(derpArray(first.payload) == [0, 255])
			#expect(client.serverInfo?.version == 2)
			sent = try await channel.waitForOutboundWrite(as: ByteBuffer.self)
			let pong = try #require(try Codec.decode(from: &sent))
			#expect(pong.header.type == .pong)
			#expect(derpArray(pong.body) == Array(0..<8))
			let second = try await client.receive()
			#expect(second.payload.count == 0)
			#expect(derpArray(first.payload) == [0, 255])
		}
	}

	@Test("EOF and invalid framing are terminal", arguments: [0, 1, 4, 5, 20, 37])
	func terminal(length: Int) async throws {
		let channel = NIOAsyncTestingChannel()
		let socket = try await ClientTests.wrap(channel)
		try await socket.executeThenClose { inbound, outbound in
			try await channel.writeInbound(handshakeVectors[3].serverGreeting())
			var client = try await Client.connect(
				inbound: inbound,
				outbound: outbound,
				keyPair: NodeKeyPair(bytes: InlineArray(repeating: 2))
			)
			_ = try await channel.waitForOutboundWrite(as: ByteBuffer.self)
			var partial = try ClientTests.packetFrame([1, 2, 3])
			partial.moveWriterIndex(to: length)
			try await channel.writeInbound(partial)
			try await channel.testingEventLoop.executeInContext {
				channel.pipeline.fireUserInboundEventTriggered(ChannelEvent.inputClosed)
			}
			let expected: ClientError = length == 0 ? .unexpectedEOF : .framing(.incompleteFrame)
			for _ in 0..<2 {
				await #expect(throws: expected) { try await client.receive() }
			}
		}
	}

	@Test("Bad authenticated info fails before subsequent peer data is delivered")
	func authentication() async throws {
		let channel = NIOAsyncTestingChannel()
		let socket = try await ClientTests.wrap(channel)
		try await socket.executeThenClose { inbound, outbound in
			var bytes = handshakeVectors[3].serverGreeting()
			var badInfo = handshakeVectors[3].serverInfoFrame()
			badInfo.setInteger(UInt8(0xff), at: 5)
			bytes.writeImmutableBuffer(badInfo)
			try bytes.writeImmutableBuffer(ClientTests.packetFrame([42]))
			try await channel.writeInbound(bytes)
			var client = try await Client.connect(
				inbound: inbound,
				outbound: outbound,
				keyPair: NodeKeyPair(bytes: InlineArray(repeating: 2))
			)
			_ = try await channel.waitForOutboundWrite(as: ByteBuffer.self)
			for _ in 0..<2 {
				await #expect(throws: ClientError.handshake(.authenticationFailed)) {
					try await client.receive()
				}
			}
			#expect(client.serverInfo == nil)
		}
	}

	@Test("Concurrent producers make complete frames while receiving")
	func duplex() async throws {
		let channel = NIOAsyncTestingChannel()
		let socket = try await ClientTests.wrap(channel)
		try await socket.executeThenClose { inbound, outbound in
			try await channel.writeInbound(handshakeVectors[3].serverGreeting())
			var client = try await Client.connect(
				inbound: inbound,
				outbound: outbound,
				keyPair: NodeKeyPair(bytes: InlineArray(repeating: 2))
			)
			_ = try await channel.waitForOutboundWrite(as: ByteBuffer.self)
			let sender = client.sender
			try await withThrowingTaskGroup(of: Void.self) { group in
				for byte in UInt8(0)..<16 {
					group.addTask {
						try await sender.send(
							to: NodePublicKey(bytes: InlineArray(repeating: 9)),
							packet: ByteBuffer(repeating: byte, count: 1420)
						)
					}
				}
				group.addTask {
					var seen = Set<UInt8>()
					for _ in 0..<16 {
						var bytes = try await channel.waitForOutboundWrite(as: ByteBuffer.self)
						let frame = try #require(try Codec.decode(from: &bytes))
						#expect(frame.header.type == .sendPacket)
						#expect(frame.body.count == 1452)
						#expect(bytes.readableBytes == 0)
						let value = frame.body[32]
						for index in 32..<frame.body.count { #expect(frame.body[index] == value) }
						seen.insert(value)
					}
					#expect(seen == Set(UInt8(0)..<16))
					try await channel.writeInbound(ClientTests.packetFrame([42]))
				}
				let packet = try await client.receive()
				#expect(derpArray(packet.payload) == [42])
				try await group.waitForAll()
			}
		}
	}

	@Test("Cancellation wakes receive and remains terminal")
	func cancellation() async throws {
		let channel = NIOAsyncTestingChannel()
		let socket = try await ClientTests.wrap(channel)
		try await socket.executeThenClose { inbound, outbound in
			try await channel.writeInbound(handshakeVectors[3].serverGreeting())
			let (ready, signal) = AsyncStream<Void>.makeStream()
			try await withThrowingTaskGroup(of: Void.self) { group in
				group.addTask {
					var client = try await Client.connect(
						inbound: inbound,
						outbound: outbound,
						keyPair: NodeKeyPair(bytes: InlineArray(repeating: 2))
					)
					signal.yield(())
					signal.finish()
					for _ in 0..<2 {
						await #expect(throws: ClientError.cancelled) { try await client.receive() }
					}
				}
				var events = ready.makeAsyncIterator()
				_ = await events.next()
				group.cancelAll()
				try await group.waitForAll()
			}
		}
	}
}

extension ClientTests {
	@Test("Frames from one read arrive as batches that end before a ping; a batch send is one write")
	func batches() async throws {
		let channel = NIOAsyncTestingChannel()
		let socket = try await ClientTests.wrap(channel)
		try await socket.executeThenClose { inbound, outbound in
			let row = handshakeVectors[3]
			try await channel.writeInbound(row.serverGreeting())
			var client = try await Client.connect(
				inbound: inbound,
				outbound: outbound,
				keyPair: NodeKeyPair(bytes: InlineArray(repeating: 2))
			)
			_ = try await channel.waitForOutboundWrite(as: ByteBuffer.self)
			var incoming = row.serverInfoFrame()
			try incoming.writeImmutableBuffer(ClientTests.packetFrame([1]))
			let ping = ByteBuffer(bytes: Array(0..<8))
			try Codec.encode(type: .ping, body: ping.readableBytesSpan, to: &incoming)
			try incoming.writeImmutableBuffer(ClientTests.packetFrame([2, 3]))
			try incoming.writeImmutableBuffer(ClientTests.packetFrame([4]))
			try await channel.writeInbound(incoming)
			let first = try await client.receiveAvailable()
			#expect(first.map { derpArray($0.payload) } == [[1]])
			#expect(try await channel.readOutbound(as: ByteBuffer.self) == nil)
			let second = try await client.receiveAvailable()
			#expect(second.map { derpArray($0.payload) } == [[2, 3], [4]])
			var pong = try await channel.waitForOutboundWrite(as: ByteBuffer.self)
			#expect(try Codec.decode(from: &pong)?.header.type == .pong)

			let peer = NodePublicKey(bytes: InlineArray(repeating: 9))
			try await client.sender.send(contentsOf: [
				(peer, ByteBuffer(bytes: [4])), (peer, ByteBuffer(bytes: [5, 6])),
			])
			var written = try await channel.waitForOutboundWrite(as: ByteBuffer.self)
			var bodies: [[UInt8]] = []
			while let frame = try Codec.decode(from: &written) {
				#expect(frame.header.type == .sendPacket)
				bodies.append(Array(derpArray(frame.body).dropFirst(32)))
			}
			#expect(bodies == [[4], [5, 6]])
		}
	}

	@Test("A partial ping after a packet does not hold the packet")
	func partialPing() async throws {
		let channel = NIOAsyncTestingChannel()
		let socket = try await ClientTests.wrap(channel)
		try await socket.executeThenClose { inbound, outbound in
			let row = handshakeVectors[3]
			try await channel.writeInbound(row.serverGreeting())
			var client = try await Client.connect(
				inbound: inbound,
				outbound: outbound,
				keyPair: NodeKeyPair(bytes: InlineArray(repeating: 2))
			)
			_ = try await channel.waitForOutboundWrite(as: ByteBuffer.self)
			var ping = ByteBuffer()
			try Codec.encode(type: .ping, body: ByteBuffer(bytes: Array(0..<8)).readableBytesSpan, to: &ping)
			var incoming = row.serverInfoFrame()
			try incoming.writeImmutableBuffer(ClientTests.packetFrame([1]))
			let head = ping.readSlice(length: Header.byteCount + 3)
			try incoming.writeImmutableBuffer(#require(head))
			try await channel.writeInbound(incoming)
			let first = try await client.receiveAvailable()
			#expect(first.map { derpArray($0.payload) } == [[1]])

			var rest = ping
			try rest.writeImmutableBuffer(ClientTests.packetFrame([2]))
			try await channel.writeInbound(rest)
			let second = try await client.receiveAvailable()
			#expect(second.map { derpArray($0.payload) } == [[2]])
			var pong = try await channel.waitForOutboundWrite(as: ByteBuffer.self)
			#expect(try Codec.decode(from: &pong)?.header.type == .pong)
		}
	}

	@Test("Packets decoded before a framing error are delivered; the error is terminal")
	func failureAfterPacket() async throws {
		let channel = NIOAsyncTestingChannel()
		let socket = try await ClientTests.wrap(channel)
		try await socket.executeThenClose { inbound, outbound in
			let row = handshakeVectors[3]
			try await channel.writeInbound(row.serverGreeting())
			var client = try await Client.connect(
				inbound: inbound,
				outbound: outbound,
				keyPair: NodeKeyPair(bytes: InlineArray(repeating: 2))
			)
			_ = try await channel.waitForOutboundWrite(as: ByteBuffer.self)
			var incoming = row.serverInfoFrame()
			try incoming.writeImmutableBuffer(ClientTests.packetFrame([1]))
			let length = Codec.maximumReceivedBodyLength + 1
			incoming.writeInteger(FrameType.recvPacket.rawValue)
			incoming.writeInteger(length)
			try await channel.writeInbound(incoming)
			let packets = try await client.receiveAvailable()
			#expect(packets.map { derpArray($0.payload) } == [[1]])
			let expected = ClientError.framing(
				.frameTooLarge(length: UInt64(length), maximum: Codec.maximumReceivedBodyLength)
			)
			for _ in 0..<2 {
				await #expect(throws: expected) { try await client.receiveAvailable() }
			}
		}
	}

	fileprivate static func wrap(_ channel: NIOAsyncTestingChannel) async throws -> HTTPTransport.Socket {
		try await channel.testingEventLoop.executeInContext {
			try HTTPTransport.Socket(wrappingChannelSynchronously: channel)
		}
	}

	fileprivate static func packetFrame(_ payload: [UInt8]) throws -> ByteBuffer {
		var bytes = ByteBuffer()
		let body = ByteBuffer(bytes: Array(repeating: UInt8(9), count: 32) + payload)
		try Codec.encode(type: .recvPacket, body: body.readableBytesSpan, to: &bytes)
		return bytes
	}
}
