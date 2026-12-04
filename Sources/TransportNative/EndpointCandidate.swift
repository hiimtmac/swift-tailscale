// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import BART

/// Host address eligible for later direct UDP endpoint construction. Retaining
/// the interface also preserves the scope needed for IPv6 link-local addresses.
package struct EndpointCandidate: Hashable, Sendable {
	package let interface: InterfaceID
	package let address: IPAddress

	package init(
		interface: InterfaceID,
		address: IPAddress
	) {
		self.interface = interface
		self.address = address
	}

	// ts_runtime::direct::DirectActor's host candidate filter, before adding a
	// bound UDP port. The monitor never advertises an invented port.
	static func accepts(_ ip: IPAddress) -> Bool {
		if ip.isIPv4 {
			if ip == .v4([0, 0, 0, 0]) || ip == .v4([255, 255, 255, 255]) { return false }
			if ip[0] == 127 || (224...239).contains(ip[0]) { return false }
			// RFC 5737 documentation ranges, then Tailscale's CGNAT range 100.64.0.0/10.
			if ip[0] == 192, ip[1] == 0, ip[2] == 2 { return false }
			if ip[0] == 198, ip[1] == 51, ip[2] == 100 { return false }
			if ip[0] == 203, ip[1] == 0, ip[2] == 113 { return false }
			return !(ip[0] == 100 && ip[1] & 0xc0 == 0x40)
		}
		if ip[0] == 255 { return false }
		if ip == .v6(.init(repeating: 0))
			|| ip == .v6([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
		{
			return false
		}
		return
			!(ip[0] == 0xfd && ip[1] == 0x7a && ip[2] == 0x11 && ip[3] == 0x5c && ip[4] == 0xa1
			&& ip[5] == 0xe0)
	}
}
