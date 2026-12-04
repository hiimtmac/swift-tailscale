// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Compatibility
import Dataplane
package import DataplaneNative
import Netstack
import NIOCore
import Transport
import Tunnel
import TunnelIO

struct NodePacketIO<C: Clock<Duration>>: Sendable {
	let peers: PeerRuntime<C, DiscoAddress>
	let stack: UserspaceStack
	let relays: MultiDERP<C>
	let direct: NodeDirectTransport<C>
	let unixTime: @Sendable () -> Duration

	func send(_ datagram: PathDiscoveryDatagram) async throws(NodeError) {
		try await send(datagram.payload, to: datagram.destination)
	}

	/// Destinations fail independently, as each is a separate send in Rust's
	/// DirectActor: one unreachable path must not drop other peers' packets.
	/// Every batch is attempted; the first failure is reported afterward.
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

	private func send(
		_ batches: borrowing PacketBatches<UnderlayDestination<DiscoAddress>>,
		at index: Int
	) async throws(NodeError) {
		if case .udp(let endpoint) = batches.batches[index].destination.endpoint,
			batches.batches[index].packets.count > 1
		{
			let address: SocketAddress
			do {
				address = try endpoint.socketAddress()
			} catch {
				throw .invalidAddress
			}
			// NIO's sequence writer requires a copyable collection. Stage one
			// batch so its datagrams share the scheduling and flush boundary.
			// Measured 24–26% faster public sends despite a small
			// allocation-count increase.
			let datagrams = UDPDriver.datagrams(
				for: batches.batches[index].packets,
				to: address,
				switches: direct.offload.switches
			)
			do {
				try await direct.send(contentsOf: datagrams)
			} catch {
				throw .udp(error)
			}
		} else if case .relay(let peer) = batches.batches[index].destination.endpoint,
			batches.batches[index].packets.count > 1
		{
			// One relay handoff and connection write per destination batch.
			let packets = DERPDatagram.batch(batches.batches[index].packets, to: peer)
			do {
				try await relays.send(contentsOf: packets, via: batches.batches[index].destination.transport)
			} catch MultiDERPError.stopped where Task.isCancelled {
				// The relay manager can publish stopped before a cancelled
				// sibling sender resumes. This is joined shutdown, not a
				// service failure; independent senders retain the stopped error.
				throw .cancelled
			} catch {
				throw .relay(error)
			}
		} else {
			for packet in batches.batches[index].packets.indices {
				let bytes = batches.batches[index].packets[packet].byteBuffer()
				try await send(bytes, to: batches.batches[index].destination)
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
				// Same cancellation ordering as the batched relay handoff above.
				throw .cancelled
			} catch {
				throw .relay(error)
			}
		case .udp(let endpoint):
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

	func receive(_ incoming: consuming InboundResult<DiscoAddress>) async throws(NodeError) {
		var incoming = consume incoming
		try await deliver(exchange(&incoming.toLocal, with: PacketBatches()))
		// A failed reply send must not discard this batch's Disco packets.
		var sendFailure: NodeError?
		do {
			try await send(incoming.toPeers)
		} catch .cancelled {
			throw .cancelled
		} catch {
			sendFailure = error
		}
		// Most data batches carry no Disco packets. Skipping the empty call avoids a
		// PeerRuntime round trip per batch; Disco is configured before transports
		// start, so an empty batch would only report availability.
		if !incoming.disco.packets.isEmpty {
			let source = incoming.disco.source
			do {
				let result = try await peers.receiveDisco(
					exchange(&incoming.disco, with: ProtocolBatch(source: source)),
					udpTransport: .init(1)
				)
				try await send(result.toPeers)
			} catch {
				// The batch API records malformed/authentication rejections per packet.
				// A thrown error here is a service failure and must reach the owner.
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

	/// Processes one relay read, crossing the peer runtime once per run of packets
	/// from the same peer, as the direct path groups each UDP read. Each group's
	/// failure is reported separately, as each packet's was before batching.
	func receiveRelay(
		_ datagrams: [DERPDatagram],
		transport: UnderlayTransportID,
		failed: (any Error) async -> Void
	) async {
		var start = 0
		while start < datagrams.count {
			let peer = datagrams[start].peer
			var end = start + 1
			while end < datagrams.count, datagrams[end].peer == peer { end += 1 }
			let source = UnderlayDestination(transport: transport, endpoint: DiscoAddress.relay(peer))
			var packets = UniqueArray<Packet>(capacity: end - start)
			for index in start..<end {
				let payload = datagrams[index].payload
				packets.append(Packet(payload.readableBytesUInt8Span))
			}
			start = end
			do {
				let result = try await peers.processInbound(packets, from: source, unixTime: unixTime())
				try await receive(result)
			} catch {
				await failed(error)
			}
		}
	}
}
