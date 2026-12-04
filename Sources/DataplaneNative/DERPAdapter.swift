// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Compatibility
package import Dataplane
// Connects ts_dataplane's underlay boundary to the existing scoped DERP client.
package import DERP
package import Keys
import NIOCore
package import PacketFilter
package import Transport
import Tunnel

/// One already-connected relay. Its caller owns connection lifetime and timers.
/// Sending awaits each whole DERP frame, preserving order and writer backpressure.
package struct DERPAdapter: Sendable {
	package let transport: UnderlayTransportID
	private let sender: PacketSender

	package init(
		transport: UnderlayTransportID,
		sender: PacketSender
	) {
		self.transport = transport
		self.sender = sender
	}

	package func send(
		_ batch: borrowing PacketBatch<UnderlayDestination<NodePublicKey>>
	) async throws(DERPAdapterError) {
		guard batch.destination.transport == transport else { throw .wrongTransport }
		for index in batch.packets.indices {
			let bytes = batch.packets[index].buffer()
			do { try await sender.send(to: batch.destination.endpoint, packet: bytes) } catch {
				throw .client(error)
			}
		}
	}

	/// Retain sender context for Disco/STUN; only WireGuard decides plaintext identity.
	package func receive<C: Clock<Duration>, F: Filter & ~Copyable>(
		_ packet: ReceivedPacket,
		into dataplane: inout DataPlane<C, NodePublicKey, F>,
		unixTime: Duration
	) -> InboundResult<NodePublicKey> {
		var packets = UniqueArray<Packet>()
		packets.append(Packet(packet.payload))
		return dataplane.processInbound(
			packets,
			from: UnderlayDestination(transport: transport, endpoint: packet.source),
			unixTime: unixTime
		)
	}
}

extension Packet {
	fileprivate func buffer() -> ByteBuffer {
		var buffer = ByteBuffer()
		buffer.writeBytes(bytes.bytes)
		return buffer
	}
}
