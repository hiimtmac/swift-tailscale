// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Tunnel

/// A protocol payload and the metadata of its optional outer encapsulation.
package struct ClassifiedPacket: ~Copyable, Sendable {
	package var packet: Packet
	package let geneve: GeneveHeader?
}
