// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import AsyncAlgorithms
import Compatibility
@testable import ControlNative
@testable import DataplaneNative
import DERP
import Disco
import Netstack
import NIOCore
import Testing
import Transport
import Tunnel
import TunnelIO

@testable import Control
@testable import Dataplane

/// Test composition only: production runtime, UDP driver and DERP sender own
/// all protocol behavior. Owned buffers cross the asynchronous I/O boundary.
struct ConnectivityIO: Sendable {
	let runtime: PeerRuntime<ContinuousClock, DiscoAddress>
	let sender: PacketSender
	let outgoing: AsyncChannel<UDPDriver.Datagram>
	let observations: ConnectivityObservations
	let applicationStack: UserspaceStack?
	let tcp: ConnectivityTCPApplications?

	func send(_ packet: PathDiscoveryDatagram) async throws {
		switch packet.destination.endpoint {
		case .relay(let node):
			try await sender.send(to: node, packet: packet.payload)
		case .udp(let endpoint):
			let address = try endpoint.socketAddress()
			await outgoing.send(.init(remoteAddress: address, data: packet.payload))
		}
	}

	func send(_ batches: borrowing PacketBatches<UnderlayDestination<DiscoAddress>>) async throws {
		for i in 0..<batches.batches.count {
			for j in 0..<batches.batches[i].packets.count {
				let packet = PathDiscoveryDatagram(
					batches.batches[i].packets[j],
					to: batches.batches[i].destination
				)
				try await send(packet)
			}
		}
	}

	func receive(_ incoming: consuming InboundResult<DiscoAddress>) async throws {
		var result = consume incoming
		let source = result.disco.source
		var local = exchange(&result.toLocal, with: PacketBatches()).takeBatches()
		for i in 0..<local.count {
			#expect(local[i].destination == OverlayTransportID(1))
			for j in 0..<local[i].packets.count {
				await observations.packet(
					local[i].packets[j].packetContents(),
					path: source.transport
				)
			}
			if let applicationStack {
				try await applicationStack.send(exchange(&local[i].packets, with: UniqueArray()))
			}
		}
		try await send(result.toPeers)
		let disco = try await runtime.receiveDisco(
			exchange(&result.disco, with: ProtocolBatch(source: source)),
			udpTransport: UnderlayTransportID(1)
		)
		#expect(disco.rejected.isEmpty)
		for pong in disco.pongs {
			let source = SocketAddressText(
				ip: (pong.observedSource.address).connectivityIP(),
				port: pong.observedSource.port
			)
			await observations.pong(source.text)
		}
		try await send(disco.toPeers)
	}
}
