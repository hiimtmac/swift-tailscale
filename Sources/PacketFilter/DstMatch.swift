// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import BART

/// A destination rule: both the port range and an IP prefix must match.
/// The enclosing Rule supplies the protocol constraint.
package struct DstMatch: Sendable, Equatable {
	package var ports: PortRange
	package var ips: [IPPrefix]

	package init(
		ports: PortRange,
		ips: [IPPrefix]
	) {
		self.ports = ports
		self.ips = ips
	}

	package func matches(_ packet: PacketInfo) -> Bool {
		ports.contains(packet.port) && ips.contains { $0.contains(packet.dst) }
	}
}
