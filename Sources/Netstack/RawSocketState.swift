// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Compatibility
import Tunnel

struct RawSocketState: ~Copyable {
	let ipv4: Bool
	let protocolNumber: UInt8
	var closed = false
	private var received: RawPacketBuffer

	init(
		ipv4: Bool,
		protocolNumber: UInt8,
		configuration: NetstackConfiguration
	) {
		self.ipv4 = ipv4
		self.protocolNumber = protocolNumber
		received = RawPacketBuffer(
			byteCapacity: configuration.rawBufferSize,
			messageCapacity: configuration.rawMessageCount
		)
	}

	mutating func receive(
		_ header: StackIPHeader,
		payload: Span<UInt8>
	) {
		let bytes = header.encode(payload, claimedPayloadLength: header.payloadRange.count)
		received.append(bytes.span)
	}

	mutating func take(maximumLength: Int? = nil) -> Packet? {
		received.take(maximumLength: maximumLength)
	}

	mutating func close() {
		closed = true
		// Release storage immediately; the interface reuses vacant indices like
		// smoltcp's SocketSet, so repeated open/close does not retain old buffers.
		received = RawPacketBuffer(byteCapacity: 0, messageCapacity: 0)
	}
}
