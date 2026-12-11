// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package struct NetworkInterface: Equatable, Sendable {
	package let id: InterfaceID
	package let name: String
	package let up: Bool
	package let mtu: UInt32?
	package let hardwareAddress: [UInt8]?
	package let metricIPv4: UInt64
	package let metricIPv6: UInt64

	package init(
		id: InterfaceID,
		name: String,
		up: Bool,
		mtu: UInt32? = nil,
		hardwareAddress: [UInt8]? = nil,
		metricIPv4: UInt64 = 0,
		metricIPv6: UInt64 = 0
	) {
		self.id = id
		self.name = name
		self.up = up
		self.mtu = mtu
		self.hardwareAddress = hardwareAddress
		self.metricIPv4 = metricIPv4
		self.metricIPv6 = metricIPv6
	}
}
