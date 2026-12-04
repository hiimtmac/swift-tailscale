// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Compatibility
package import Dataplane
package import Keys
import NIOCore
package import Transport
import Tunnel

extension MultiDERP {
	/// Relay dispatch for the same batches produced by PeerRuntime/DataPlane.
	/// Borrow the uniquely owned packets, copying bytes once into the async I/O
	/// handoff just as the existing single-connection DERPAdapter does.
	package func send(_ batch: borrowing PacketBatch<UnderlayDestination<NodePublicKey>>) async throws(MultiDERPError) {
		var packets: [DERPDatagram] = []
		packets.reserveCapacity(batch.packets.count)
		for index in batch.packets.indices {
			packets.append(DERPDatagram(peer: batch.destination.endpoint, payload: batch.packets[index].relayPayload()))
		}
		try await send(contentsOf: packets, via: batch.destination.transport)
	}
}

extension Packet {
	fileprivate func relayPayload() -> ByteBuffer {
		var payload = ByteBuffer()
		payload.writeBytes(bytes.bytes)
		return payload
	}
}
