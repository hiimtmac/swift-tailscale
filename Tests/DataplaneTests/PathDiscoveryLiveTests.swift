// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// scripts/interop/live.py run path-discovery owns the pinned Go fixtures.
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

@Suite("Direct discovery with pinned Go UDP/DERP", .timeLimit(.minutes(1)))
struct PathDiscoveryLiveTests {
	private enum LiveError: Error { case timeout }

	@Test(.enabled(if: ProcessInfo.processInfo.environment["SWIFT_TAILSCALE_DISCOVERY_ENDPOINT"] != nil))
	func transitions() async throws {
		let env = ProcessInfo.processInfo.environment
		let port = try #require(env["SWIFT_TAILSCALE_DISCO_EXCHANGE_PORT"].flatMap(Int.init))
		let roots = try #require(env["SWIFT_TAILSCALE_DISCO_EXCHANGE_CA"])
		let discoText = try #require(env["SWIFT_TAILSCALE_DISCO_EXCHANGE_KEY"])
		let remote = try #require(env["SWIFT_TAILSCALE_DISCOVERY_ENDPOINT"])
		let clock = ContinuousClock()
		try await withThrowingTaskGroup(of: Void.self) { group in
			defer { group.cancelAll() }
			group.addTask {
				try await run(port: port, roots: roots, discoText: discoText, remote: remote, clock: clock)
			}
			group.addTask {
				try await clock.sleep(for: .seconds(30))
				throw LiveError.timeout
			}
			_ = try await group.next()
		}
	}

	private func run(
		port: Int,
		roots: String,
		discoText: String,
		remote: String,
		clock: ContinuousClock
	) async throws {
		let own = try NodeKeyPair(bytes: .init(repeating: 4))
		let ownPublic = own.publicKey
		let runtime = PeerRuntime(
			key: own.privateKey.clone(),
			clock: clock,
			overlay: OverlayTransportID(1),
			relayEndpoint: { DiscoAddress.relay($0) }
		)
		try await runtime.configureDisco(key: DiscoKeyPair())
		var peer = try Control::Node.peerNode(2)
		peer.key = try NodeKeyPair(bytes: .init(repeating: 3)).publicKey
		peer.discoKey = try DiscoPublicKey(text: "discokey:" + discoText)
		peer.endpoints = try [SocketAddressText(remote)]
		peer.addresses = try [IPPrefixText("100.0.0.2/32")]
		peer.allowedIps = nil
		peer.homeDerp = 1
		let peerKey = peer.key
		try await runtime.apply(NetmapSnapshot.runtimeSnapshot([peer]))
		await runtime.updateDERPTransports([1: discoveryDERP])
		let peerID = try #require(await runtime.peerID(.controlID(2)))
		_ = try await runtime.processOutbound(packets([udpPacket()]), unixTime: .zero)
		let socket = try await UDPDriver.bind(host: "127.0.0.1", port: 0)
		let localPort = try #require(socket.channel.localAddress?.port)
		try await runtime.updateDiscoveryEndpoints([
			Control::Endpoint(address: SocketAddressText("127.0.0.1:\(localPort)"), type: .local)
		])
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
					let sender = client.sender
					try await sender.send(to: ownPublic, packet: ByteBuffer(bytes: [0x72]))
					#expect(try await client.receive().source == ownPublic)
					let (rounds, roundSent) = AsyncStream<Void>.makeStream()
					let (pongs, pongReceived) = AsyncStream<Void>.makeStream()
					try await withThrowingTaskGroup(of: Void.self) { group in
						defer { group.cancelAll() }
						group.addTask {
							do throws(PeerRuntimeError) {
								try await runtime.runPathDiscovery(
									transport: discoveryUDP,
									send: { packet in
										do {
											switch packet.destination.endpoint {
											case .relay(let node):
												#expect(packet.destination.transport == discoveryDERP)
												try await sender.send(to: node, packet: packet.payload)
												roundSent.yield(())
											case .udp(let endpoint):
												#expect(packet.destination.transport == discoveryUDP)
												try await outbound.write(
													.init(remoteAddress: address(endpoint), data: packet.payload)
												)
											}
										} catch {
											if !Task.isCancelled { Issue.record("Discovery send failed: \(error)") }
										}
									}
								)
							} catch {
								if case .cancelled = error {} else { throw error }
							}
						}
						group.addTask {
							do {
								for try await batch in inbound {
									for datagram in batch {
										let endpoint = try Endpoint(
											address: IPAddressText(datagram.remoteAddress.ipAddress!).address,
											port: UInt16(datagram.remoteAddress.port!)
										)
										let source = UnderlayDestination(
											transport: discoveryUDP,
											endpoint: DiscoAddress.udp(endpoint)
										)
										var packets = UniqueArray<Tunnel.Packet>()
										packets.append(Tunnel.Packet(datagram.data.readableBytesUInt8Span))
										var classified = try await runtime.processInbound(
											packets,
											from: source,
											unixTime: .zero
										)
										let result = try await runtime.receiveDisco(
											Swift::exchange(&classified.disco, with: ProtocolBatch(source: source)),
											udpTransport: discoveryUDP
										)
										#expect(result.rejected.isEmpty)
										for pong in result.pongs {
											#expect(pong.peer == peerID)
											#expect(pong.observedSource.port == UInt16(localPort))
											pongReceived.yield(())
										}
									}
								}
							} catch {
								if !Task.isCancelled { throw error }
							}
						}
						var generations = rounds.makeAsyncIterator()
						var responses = pongs.makeAsyncIterator()
						for (index, expected) in [discoveryDERP, discoveryUDP, discoveryDERP, discoveryUDP]
							.enumerated()
						{
							#expect(await generations.next() != nil)
							#expect(await runtime.underlayRoute(peerID)?.transport == expected)
							if index == 0 || index == 2 { #expect(await responses.next() != nil) }
						}
						try await sender.send(to: peerKey, packet: ByteBuffer(bytes: Array("done".utf8)))
					}
					#expect(await runtime.pendingDiscoProbeCount == 0)
					#expect(await runtime.underlayRoute(peerID)?.transport == discoveryDERP)
				} catch {
					throw .io(String(describing: error))
				}
			}
		}
	}

	private func address(_ endpoint: Endpoint) throws -> SocketAddress {
		try endpoint.socketAddress()
	}
}
