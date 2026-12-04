// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// A requested destination: a host name or numeric address, and a port.
@_spi(AdapterSupport) public struct ProxyDestination: Sendable, Equatable {
	public let host: String
	public let port: UInt16

	public init(host: String, port: UInt16) {
		self.host = host
		self.port = port
	}
}
