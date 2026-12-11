// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Dataplane
package import NIOCore
package import Transport
import Tunnel

/// Owned bytes at the asynchronous socket/relay boundary, like DERPDatagram.
package struct PathDiscoveryDatagram: Sendable {
	package let destination: UnderlayDestination<DiscoAddress>
	package let payload: ByteBuffer

	init(
		_ packet: borrowing Packet,
		to destination: UnderlayDestination<DiscoAddress>
	) {
		self.destination = destination
		var payload = ByteBuffer()
		payload.writeBytes(packet.bytes.bytes)
		self.payload = payload
	}
}
