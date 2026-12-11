// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Connects the peer runtime, relay and netstack without control-plane services.

import BART
import Compatibility
import Dataplane
import DataplaneNative
import Disco
import Netstack
import NIOCore
import Tailscale
import Transport
import Tunnel
import TunnelIO

/// Moves packets between the peer runtime, the relay manager, the direct UDP
/// sockets and the netstack. Without direct paths, UDP datagrams are dropped,
/// so every peer stays on DERP.
struct TailcatPacketIO<C: Clock<Duration>>: Sendable {
	let peers: PeerRuntime<C, DiscoAddress>
	let stack: UserspaceStack
	let relays: MultiDERP<C>
	let direct: TailcatDirectTransport?
	let unixTime: @Sendable () -> Duration

	func send(_ datagram: PathDiscoveryDatagram) async throws(NodeError) {
		try await send(datagram.payload, to: datagram.destination)
	}

	/// Every destination is attempted; the first failure is reported afterward,
	/// so one unreachable path cannot drop other peers' packets.
	func send(_ batches: borrowing PacketBatches<UnderlayDestination<DiscoAddress>>) async throws(NodeError) {
		var failure: NodeError?
		for index in batches.batches.indices {
			do {
				try await send(batches, at: index)
			} catch .cancelled {
				throw .cancelled
			} catch {
				if failure == nil { failure = error }
			}
		}
		if let failure { throw failure }
	}

	/// One destination's batch crosses to its socket or relay in a single
	/// handoff, as the node's NodePacketIO does: UDP runs share GSO buffers and
	/// one flush, relay packets one connection write. Sending each datagram
	/// separately halved direct Swift-sender throughput.
	private func send(
		_ batches: borrowing PacketBatches<UnderlayDestination<DiscoAddress>>,
		at index: Int
	) async throws(NodeError) {
		let destination = batches.batches[index].destination
		guard batches.batches[index].packets.count > 1 else {
			for packet in batches.batches[index].packets.indices {
				try await send(Self.byteBuffer(batches.batches[index].packets[packet]), to: destination)
			}
			return
		}
		switch destination.endpoint {
		case .udp(let endpoint):
			guard let direct else { return }
			let address: SocketAddress
			do {
				address = try endpoint.socketAddress()
			} catch {
				throw .invalidAddress
			}
			let datagrams = UDPDriver.datagrams(for: batches.batches[index].packets, to: address)
			do {
				try await direct.send(contentsOf: datagrams)
			} catch {
				throw .udp(error)
			}
		case .relay(let peer):
			let packets = DERPDatagram.batch(batches.batches[index].packets, to: peer)
			do {
				try await relays.send(contentsOf: packets, via: destination.transport)
			} catch MultiDERPError.stopped where Task.isCancelled {
				throw .cancelled
			} catch {
				throw .relay(error)
			}
		}
	}

	private func send(
		_ bytes: ByteBuffer,
		to destination: UnderlayDestination<DiscoAddress>
	) async throws(NodeError) {
		switch destination.endpoint {
		case .relay(let peer):
			do {
				try await relays.send(DERPDatagram(peer: peer, payload: bytes), via: destination.transport)
			} catch MultiDERPError.stopped where Task.isCancelled {
				throw .cancelled
			} catch {
				throw .relay(error)
			}
		case .udp(let endpoint):
			guard let direct else { return }
			let address: SocketAddress
			do {
				address = try endpoint.socketAddress()
			} catch {
				throw .invalidAddress
			}
			do {
				try await direct.send(.init(remoteAddress: address, data: bytes))
			} catch {
				throw .udp(error)
			}
		}
	}

	/// Copies one packet before the asynchronous relay or socket handoff. The node's
	/// equivalent stays internal to `Tailscale` so its send path is unchanged.
	static func byteBuffer(_ packet: borrowing Tunnel::Packet) -> ByteBuffer {
		var buffer = ByteBuffer()
		buffer.writeBytes(packet.bytes.bytes)
		return buffer
	}

	func receive(_ incoming: consuming InboundResult<DiscoAddress>) async throws(NodeError) {
		var incoming = consume incoming
		try await deliver(exchange(&incoming.toLocal, with: PacketBatches()))
		var sendFailure: NodeError?
		do {
			try await send(incoming.toPeers)
		} catch .cancelled {
			throw .cancelled
		} catch {
			sendFailure = error
		}
		if !incoming.disco.packets.isEmpty {
			let source = incoming.disco.source
			do {
				let result = try await peers.receiveDisco(
					exchange(&incoming.disco, with: ProtocolBatch(source: source)),
					udpTransport: .init(1)
				)
				try await send(result.toPeers)
			} catch {
				throw .service(error, in: .discovery)
			}
		}
		if let sendFailure { throw sendFailure }
	}

	func deliver(_ incoming: consuming PacketBatches<OverlayTransportID>) async throws(NodeError) {
		var batches = incoming.takeBatches()
		for index in batches.indices where batches[index].destination == OverlayTransportID(1) {
			do {
				try await stack.send(exchange(&batches[index].packets, with: UniqueArray()))
			} catch {
				throw .socket(error)
			}
		}
	}

	/// Crosses the peer runtime once per run of packets from the same peer.
	func receiveRelay(
		_ datagrams: [DERPDatagram],
		transport: UnderlayTransportID
	) async throws(NodeError) {
		var start = 0
		var failure: NodeError?
		while start < datagrams.count {
			let peer = datagrams[start].peer
			var end = start + 1
			while end < datagrams.count, datagrams[end].peer == peer { end += 1 }
			let source = UnderlayDestination(transport: transport, endpoint: DiscoAddress.relay(peer))
			var packets = UniqueArray<Tunnel::Packet>(capacity: end - start)
			for index in start..<end {
				let payload = datagrams[index].payload
				packets.append(Tunnel::Packet(payload.readableBytesUInt8Span))
			}
			start = end
			do {
				let result = try await peers.processInbound(packets, from: source, unixTime: unixTime())
				try await receive(result)
			} catch let error as NodeError {
				if failure == nil { failure = error }
			} catch {
				if failure == nil { failure = .service(error, in: .forwarding) }
			}
		}
		if let failure { throw failure }
	}
}
