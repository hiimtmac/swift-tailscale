// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
import Compatibility
@testable import ControlNative
@testable import DataplaneNative
import DERP
@testable import DERPNative
import Disco
import Keys
import NIOCore
import NIOSSL
import PlatformFoundation
import Testing
import Transport
import Tunnel
import TunnelIO

import struct Disco.Endpoint

@testable import Control
@testable import Dataplane

@Suite("Disco exchange with pinned Go over UDP/DERP", .timeLimit(.minutes(1)))
struct DiscoExchangeLiveTests {
	@Test(.enabled(if: ProcessInfo.processInfo.environment["SWIFT_TAILSCALE_DISCO_EXCHANGE_PORT"] != nil))
	func exchange() async throws {
		let env = ProcessInfo.processInfo.environment
		let port = try #require(env["SWIFT_TAILSCALE_DISCO_EXCHANGE_PORT"].flatMap(Int.init))
		let roots = try #require(env["SWIFT_TAILSCALE_DISCO_EXCHANGE_CA"])
		let discoText = try #require(env["SWIFT_TAILSCALE_DISCO_EXCHANGE_KEY"])
		let clock = ContinuousClock()
		try await withThrowingTaskGroup(of: Void.self) { group in
			defer { group.cancelAll() }
			group.addTask { try await run(port: port, roots: roots, discoText: discoText, clock: clock) }
			group.addTask {
				try await clock.sleep(for: .seconds(30))
				throw LiveError.timeout
			}
			_ = try await group.next()
		}
	}

	private enum LiveError: Error { case timeout, incomplete }

	private func run<C: Clock<Duration>>(
		port: Int,
		roots: String,
		discoText: String,
		clock: C
	) async throws {
		let own = try NodeKeyPair(bytes: .init(repeating: 4))
		let ownPublic = own.publicKey
		var local = Control::Node()
		local.id = 1
		local.stableId = "swift"
		local.key = ownPublic
		let key = DiscoKeyPair()
		local.discoKey = key.publicKey
		var peer = Control::Node()
		peer.id = 2
		peer.stableId = "go"
		peer.key = try NodeKeyPair(bytes: .init(repeating: 3)).publicKey
		peer.discoKey = try DiscoPublicKey(text: "discokey:" + discoText)
		let peerKey = peer.key
		let runtime = PeerRuntime(
			key: own.privateKey.clone(),
			clock: clock,
			overlay: OverlayTransportID(1),
			relayEndpoint: { DiscoAddress.relay($0) }
		)
		try await runtime.configureDisco(key: key)
		try await runtime.apply(NetmapSnapshot.runtimeSnapshot([peer], local: local))
		await runtime.updateDERPTransports([1: UnderlayTransportID(2)])
		let peerID = try #require(await runtime.peerID(.controlID(2)))
		let socket = try await UDPDriver.bind(host: "127.0.0.1", port: 0)
		let localPort = try #require(socket.channel.localAddress?.port)
		let endpoint = Endpoint(address: .v4([127, 0, 0, 1]), port: UInt16(localPort))
		let udp = UnderlayTransportID(1)
		try await socket.executeThenClose { inbound, outbound in
			try await HTTPTransport.withConnection(
				to: SocketAddress(ipAddress: "127.0.0.1", port: port),
				serverName: "localhost",
				trustRoots: .file(roots),
				clock: clock
			) { input, output throws(ConnectionError) in
				do {
					var client = try await Client.connect(
						inbound: input,
						outbound: output,
						keyPair: NodeKeyPair(bytes: .init(repeating: 4))
					)
					try await client.sender.send(to: ownPublic, packet: ByteBuffer(bytes: [0x72]))
					let ready = try await client.receive()
					#expect(ready.source == ownPublic)
					let cmm = try await runtime.makeCallMeMaybe(to: peerID, endpoints: [endpoint])
					try await client.sender.send(to: peerKey, packet: buffer(cmm))
					let relayed = try await client.receive()
					#expect(relayed.source == peerKey)
					let reply = try await deliver(
						relayed.payload,
						runtime: runtime,
						source: .init(transport: UnderlayTransportID(2), endpoint: .relay(relayed.source))
					)
					try #require(reply.toPeers.batches.count == 1)
					#expect(reply.toPeers.batches[0].destination.endpoint == .relay(peerKey))
					#expect(reply.toPeers.batches[0].destination.transport == UnderlayTransportID(2))
					try #require(reply.toPeers.batches[0].packets.count == 1)
					try await client.sender.send(
						to: peerKey,
						packet: buffer(reply.toPeers.batches[0].packets[0])
					)
					let assisted = try await client.receive()
					#expect(assisted.source == peerKey)
					let assistance = try await deliver(
						assisted.payload,
						runtime: runtime,
						source: .init(transport: UnderlayTransportID(2), endpoint: .relay(assisted.source))
					)
					#expect(assistance.toPeers.batches.count == 1)
					guard case .udp(let remote) = assistance.toPeers.batches[0].destination.endpoint else {
						throw LiveError.incomplete
					}
					try await emit(assistance, to: outbound)
					let probe = try await runtime.makeDiscoPing(to: peerID, endpoint: remote)
					try await outbound.write(.init(remoteAddress: socketAddress(remote), data: buffer(probe)))
					var matched = 0
					var rejected = 0
					var replies = 0
					reading: for try await batch in inbound {
						for datagram in batch {
							let src = try Endpoint(
								address: IPAddressText(datagram.remoteAddress.ipAddress!).address,
								port: UInt16(datagram.remoteAddress.port!)
							)
							let received = try await deliver(
								datagram.data.readableBytesUInt8Span,
								runtime: runtime,
								source: .init(transport: udp, endpoint: .udp(src))
							)
							matched += received.pongs.count
							rejected += received.rejected.count
							replies += received.toPeers.batches.count
							for error in received.rejected { #expect(error == .crypto(.authenticationFailed)) }
							for pong in received.pongs {
								#expect(pong.peer == peerID)
								#expect(pong.endpoint == remote)
								#expect(pong.observedSource == endpoint)
								#expect(pong.latency >= .zero)
							}
							try await emit(received, to: outbound)
							if matched == 1, rejected == 1, replies == 1 { break reading }
						}
					}
					#expect(matched == 1 && rejected == 1 && replies == 1)
					#expect(await runtime.pendingDiscoProbeCount == 0)
					try await client.sender.send(to: peerKey, packet: ByteBuffer(bytes: Array("done".utf8)))
				} catch {
					throw .io(String(describing: error))
				}
			}
		}
	}

	private func deliver<C: Clock<Duration>>(
		_ bytes: Span<UInt8>,
		runtime: PeerRuntime<C, DiscoAddress>,
		source: UnderlayDestination<DiscoAddress>
	) async throws -> DiscoExchangeResult {
		var packets = UniqueArray<Tunnel.Packet>()
		packets.append(Tunnel.Packet(bytes))
		var classified = try await runtime.processInbound(packets, from: source, unixTime: .zero)
		#expect(Bool(classified.toLocal.batches.isEmpty))
		return try await runtime.receiveDisco(
			Swift::exchange(
				&classified.disco,
				with: ProtocolBatch(source: source)
			),
			udpTransport: UnderlayTransportID(1)
		)
	}

	private func buffer(_ packet: borrowing Tunnel.Packet) -> ByteBuffer {
		var result = ByteBuffer()
		result.writeBytes(packet.bytes.bytes)
		return result
	}

	private func socketAddress(_ endpoint: Endpoint) throws -> SocketAddress {
		try endpoint.socketAddress()
	}

	private func emit(
		_ output: borrowing DiscoExchangeResult,
		to writer: NIOAsyncChannelOutboundWriter<UDPDriver.Datagram>
	) async throws {
		for i in 0..<output.toPeers.batches.count {
			guard case .udp(let endpoint) = output.toPeers.batches[i].destination.endpoint else {
				throw LiveError.incomplete
			}
			for j in 0..<output.toPeers.batches[i].packets.count {
				try await writer.write(
					.init(
						remoteAddress: socketAddress(endpoint),
						data: buffer(output.toPeers.batches[i].packets[j])
					)
				)
			}
		}
	}
}
