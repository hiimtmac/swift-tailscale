// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Compatibility
package import Transport
import Tunnel

/// Source context is not authenticated WireGuard identity. Each packet keeps
/// its own encapsulation metadata as it moves between owners.
package struct ProtocolBatch<Address: Hashable>: ~Copyable {
	package let source: UnderlayDestination<Address>
	package var packets = UniqueArray<ClassifiedPacket>()

	package init(source: UnderlayDestination<Address>) {
		self.source = source
	}

	mutating func append(
		_ packet: consuming Packet,
		geneve: GeneveHeader?
	) {
		packets.append(ClassifiedPacket(packet: packet, geneve: geneve))
	}
}
extension ProtocolBatch: Sendable where Address: Sendable {}
