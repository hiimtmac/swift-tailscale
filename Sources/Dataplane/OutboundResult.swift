// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Transport
package struct OutboundResult<Address: Hashable>: ~Copyable {
	package var toPeers = PacketBatches<UnderlayDestination<Address>>()
	package var loopback = PacketBatches<OverlayTransportID>()
}
extension OutboundResult: Sendable where Address: Sendable {}
