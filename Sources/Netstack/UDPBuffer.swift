// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import DequeModule
import Tunnel

/// Reuses the checked byte ring, including padding-descriptor exhaustion. The
/// parallel metadata ring tracks successful messages only, never padding entries.
struct UDPBuffer: ~Copyable {
	private var packets: RawPacketBuffer
	private var metadata: RigidDeque<UDPBufferMetadata>

	init(
		byteCapacity: Int,
		messageCapacity: Int
	) {
		packets = RawPacketBuffer(byteCapacity: byteCapacity, messageCapacity: messageCapacity)
		metadata = RigidDeque(capacity: messageCapacity)
	}

	mutating func append(
		_ payload: Span<UInt8>,
		endpoint: UDPEndpoint
	) -> Bool {
		guard packets.append(payload) else { return false }
		metadata.append(UDPBufferMetadata(endpoint: endpoint, length: payload.count))
		return true
	}

	var hasDatagram: Bool { packets.hasPacket }

	mutating func take<Buffer: SocketReceiveBuffer & ~Copyable>(
		maximumLength: Int? = nil,
		as bufferType: Buffer.Type = Packet.self
	) -> UDPDatagram<Buffer>? {
		guard let packet = packets.take(maximumLength: maximumLength, as: bufferType) else { return nil }
		let entry = metadata.removeFirst()
		let truncated = maximumLength.map { entry.length > $0 } ?? false
		return UDPDatagram(
			payload: packet,
			remote: entry.endpoint,
			truncatedLength: truncated ? entry.length : nil
		)
	}
}

// Module scope avoids the retained Swift 6.4.1 nested ring-entry metadata defect.
struct UDPBufferMetadata {
	let endpoint: UDPEndpoint
	let length: Int
}
