// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import BART

package struct NetworkRoute: Hashable, Sendable {
	package struct ID: Hashable, Sendable {
		package let destination: InterfaceAddress
		package let gateways: [IPAddress]
	}
	package let id: ID
	package let metric: UInt64
	package var destination: InterfaceAddress { id.destination }
	package var gateways: [IPAddress] { id.gateways }
	package var isDefault: Bool { destination.prefixLength == 0 && !gateways.isEmpty }

	package init(
		destination: InterfaceAddress,
		gateways: [IPAddress] = [],
		metric: UInt64 = 0
	) {
		id = ID(destination: destination, gateways: gateways)
		self.metric = metric
	}
}
