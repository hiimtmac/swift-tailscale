// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
import Compatibility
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

private typealias RelayCore = DataPlane<DataplaneClock, NodePublicKey, BartFilter>

@Suite("Dataplane encrypted relay integration")
struct DERPAssemblyTests {
	@Test("WireGuard handshake, queued IP packet, DERP framing, source filter and ACL")
	func encryptedRelay() async throws {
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
			let ka = NodePrivateKey()
			let kb = NodePrivateKey()
			let pa = ka.publicKey
			let pb = kb.publicKey
			var a = DERPAssemblyTests.relayCore(key: ka, peer: pb)
			var b = DERPAssemblyTests.relayCore(key: kb, peer: pa)
			let original = udpPacket()
			var initial = a.processOutbound(packets([original]), unixTime: .zero)
			var response = try await DERPAssemblyTests.relayStep(
				exchange(&initial.toPeers, with: PacketBatches()),
				source: pa,
				adapter: adapter,
				channel: channel,
				client: &client,
				core: &b
			)
			var confirmation = try await DERPAssemblyTests.relayStep(
				exchange(&response.toPeers, with: PacketBatches()),
				source: pb,
				adapter: adapter,
				channel: channel,
				client: &client,
				core: &a
			)
			let result = try await DERPAssemblyTests.relayStep(
				exchange(&confirmation.toPeers, with: PacketBatches()),
				source: pa,
				adapter: adapter,
				channel: channel,
				client: &client,
				core: &b
			)
			#expect((result.toLocal).contents() == [OverlayTransportID(4): [original]])
			#expect(
				result.toPeers.batches.isEmpty && result.disco.packets.isEmpty
					&& result.stun.packets.isEmpty
			)
		}
	}
}

extension DERPAssemblyTests {
	fileprivate static func relayCore(
		key: consuming NodePrivateKey,
		peer: NodePublicKey
	) -> RelayCore {
		var core = RelayCore(key: key, clock: DataplaneClock(), filter: BartFilter())
		core.wireguard.upsertPeer(PeerConfig(id: Tunnel.PeerID(1), key: peer, psk: .init(repeating: 0)))
		var outgoing = Table<OutboundOverlayRouter.Action>()
		outgoing.insert(IPPrefix(.v4([0, 0, 0, 0]), length: 0), .wireguard(Transport::PeerID(1)))
		core.outboundOverlay.replaceRoutes(outgoing)
		var incoming = Table<InboundOverlayRouter.Action>()
		incoming.insert(IPPrefix(.v4([0, 0, 0, 0]), length: 0), .toOverlay(OverlayTransportID(4)))
		core.inboundOverlay.replaceRoutes(incoming)
		core.outboundUnderlay.routes[Transport::PeerID(1)] =
			UnderlayDestination(transport: UnderlayTransportID(7), endpoint: peer)
		core.sourceOwners.insert(IPPrefix(.v4([100, 0, 0, 1]), length: 32), Transport::PeerID(1))
		core.filter.insert(
			"udp",
			rules: [
				Rule(
					src: SrcMatch(pfxs: [IPPrefix(.v4([100, 0, 0, 1]), length: 32)]),
					protos: [.udp],
					dst: [
						DstMatch(
							ports: PortRange(first: 80, last: 80),
							ips: [IPPrefix(.v4([100, 0, 0, 2]), length: 32)]
						)
					]
				)
			]
		)
		return core
	}

	/// In-memory relay changes only sendPacket's destination envelope to recvPacket's
	/// source envelope. The actual DERP client/adapter and encrypted bytes are used.
	fileprivate static func relayStep(
		_ output: consuming PacketBatches<UnderlayDestination<NodePublicKey>>,
		source: NodePublicKey,
		adapter: DERPAdapter,
		channel: NIOAsyncTestingChannel,
		client: inout Client,
		core: inout RelayCore
	) async throws -> InboundResult<NodePublicKey> {
		let batches = output.takeBatches()
		#expect(batches.count == 1)
		#expect(batches[0].packets.count == 1)
		try await adapter.send(batches[0])
		var sent = try await channel.waitForOutboundWrite(as: ByteBuffer.self)
		let frame = try #require(try Codec.decode(from: &sent))
		#expect(frame.header.type == .sendPacket)
		let destination = batches[0].destination.endpoint
		for i in 0..<32 { #expect(frame.body[i] == destination.bytes[i]) }
		var received = ByteBuffer()
		try Codec.encode(
			type: .recvPacket,
			body: source.bytes.bytes,
			extraPayload: frame.body.extracting(32...).bytes,
			to: &received
		)
		// Fragment the envelope to also exercise buffering at the assembly boundary.
		try await channel.writeInbound(received.readSlice(length: 9)!)
		try await channel.writeInbound(received)
		let packet = try await client.receive()
		return adapter.receive(packet, into: &core, unixTime: .zero)
	}
}
