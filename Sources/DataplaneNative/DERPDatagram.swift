// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Compatibility
import Dataplane
package import Keys
package import NIOCore
package import Tunnel

/// An owned packet crossing a relay task boundary. NIO retains its byte storage.
package struct DERPDatagram: Sendable {
	package let peer: NodePublicKey
	package let payload: ByteBuffer

	package init(
		peer: NodePublicKey,
		payload: ByteBuffer
	) {
		self.peer = peer
		self.payload = payload
	}
}

extension DERPDatagram {
	/// One destination's batch as datagrams that slice a single buffer. Each
	/// `ByteBuffer` is a storage object plus its bytes, so a buffer per packet
	/// cost two allocations per relayed packet.
	/// Packets are written before any slice is taken: a slice shares the
	/// storage, so a later write would copy the whole buffer.
	package static func batch(
		_ packets: borrowing UniqueArray<Tunnel::Packet>,
		to peer: NodePublicKey
	) -> [DERPDatagram] {
		var total = 0
		for index in packets.indices { total += packets[index].count }
		var buffer = ByteBufferAllocator().buffer(capacity: total)
		#if APPLE_26_SUBSTITUTES
			// The Apple 26 wrapper's subscript cannot extend an element borrow.
			for index in packets.indices { buffer.writeBytes(packets.span[index].bytes.bytes) }
		#else
			for index in packets.indices { buffer.writeBytes(packets[index].bytes.bytes) }
		#endif
		var datagrams: [DERPDatagram] = []
		datagrams.reserveCapacity(packets.count)
		for index in packets.indices {
			datagrams.append(DERPDatagram(peer: peer, payload: buffer.readSlice(length: packets[index].count)!))
		}
		return datagrams
	}
}
