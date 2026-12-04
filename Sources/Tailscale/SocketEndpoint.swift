// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// A numeric address and port used by an overlay socket.
public struct SocketEndpoint: Sendable, Hashable, CustomStringConvertible {
	public let address: IPAddress
	public let port: UInt16

	public init(
		address: IPAddress,
		port: UInt16
	) {
		self.address = address
		self.port = port
	}

	public var description: String {
		address.isIPv4 ? "\(address):\(port)" : "[\(address)]:\(port)"
	}
}
