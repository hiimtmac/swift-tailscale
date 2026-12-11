// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import BART

/// The packet metadata needed by a filter, owned independently of packet bytes.
/// The caller supplies the relevant port; this type does not parse a packet.
@usableFromInline
package struct PacketInfo: Sendable, Equatable {
	package var src: IPAddress
	package var dst: IPAddress
	package var ipProto: IpProto
	package var port: UInt16

	package init(
		src: IPAddress,
		dst: IPAddress,
		ipProto: IpProto,
		port: UInt16
	) {
		self.src = src
		self.dst = dst
		self.ipProto = ipProto
		self.port = port
	}
}
