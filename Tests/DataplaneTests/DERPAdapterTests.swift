// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
@testable import DataplaneNative
import DERP
@testable import DERPNative
import Keys
import NIOCore
import NIOEmbedded
import PacketFilter
import Testing
import Transport
import Tunnel

@testable import Dataplane

@Suite("Dataplane DERP adapter")
struct DERPAdapterTests {
	@Test("Real DERP sender/receiver framing, transport identity, and protocol handoff")
	func relay() async throws {
		let channel = NIOAsyncTestingChannel()
		let socket = try await channel.testingEventLoop.executeInContext {
			try HTTPTransport.Socket(wrappingChannelSynchronously: channel)
		}
		try await socket.executeThenClose { inbound, outbound in
			let server = NodePrivateKey()
			var greeting = ByteBuffer()
			var body = ByteBuffer(bytes: [0x44, 0x45, 0x52, 0x50, 0xf0, 0x9f, 0x94, 0x91])
			body.writeBytes(server.publicKey.bytes.bytes)
			try Codec.encode(type: .serverKey, body: body.readableBytesSpan, to: &greeting)
			try await channel.writeInbound(greeting)
			var client = try await Client.connect(
				inbound: inbound,
				outbound: outbound,
				keyPair: NodeKeyPair()
			)
			_ = try await channel.waitForOutboundWrite(as: ByteBuffer.self)
			let adapter = DERPAdapter(transport: UnderlayTransportID(7), sender: client.sender)
			let peer = NodePublicKey(bytes: .init(repeating: 9))
			let destination = UnderlayDestination(transport: UnderlayTransportID(7), endpoint: peer)
			let sent = PacketBatch(destination: destination, packets: packets([[1, 2], [3, 4]]))
			try await adapter.send(sent)
			for expected: [UInt8] in [[1, 2], [3, 4]] {
				var bytes = try await channel.waitForOutboundWrite(as: ByteBuffer.self)
				let frame = try #require(try Codec.decode(from: &bytes))
				#expect(frame.header.type == .sendPacket)
				#expect(frame.body.count == 34 && frame.body[0] == 9)
				#expect(frame.body[32] == expected[0] && frame.body[33] == expected[1])
			}
			let wrong = PacketBatch(
				destination: UnderlayDestination(transport: UnderlayTransportID(8), endpoint: peer)
			)
			await #expect(throws: DERPAdapterError.wrongTransport) { try await adapter.send(wrong) }

			let disco = [0x54, 0x53, 0xf0, 0x9f, 0x92, 0xac] + [UInt8](repeating: 0, count: 32)
			var frame = ByteBuffer()
			try Codec.encode(
				type: .recvPacket,
				body: peer.bytes.bytes,
				extraPayload: disco.span.bytes,
				to: &frame
			)
			try await channel.writeInbound(frame)
			let received = try await client.receive()
			var core = DataPlane<DataplaneClock, NodePublicKey, DropAllFilter>(
				key: NodePrivateKey(),
				clock: DataplaneClock()
			)
			let result = adapter.receive(received, into: &core, unixTime: .zero)
			#expect(result.disco.source == destination)
			#expect(batchContents(result.disco.packets) == [disco])
		}
	}
}
