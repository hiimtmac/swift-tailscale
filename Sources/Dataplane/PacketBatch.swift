// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Compatibility
package import Tunnel

/// One destination and its uniquely owned packets, in delivery order.
package struct PacketBatch<Destination>: ~Copyable {
	package let destination: Destination
	package var packets: UniqueArray<Packet>

	package init(
		destination: Destination,
		packets: consuming UniqueArray<Packet> = UniqueArray()
	) {
		self.destination = destination
		self.packets = packets
	}
}

extension PacketBatch: Sendable where Destination: Sendable {}
