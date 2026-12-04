// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// An immutable resolution snapshot. Keep `hostname` as the application/TLS
/// authority; use `address` only for the transport destination. An answer does
/// not change when control renames or removes the node; resolve again to refresh.
public struct ResolvedHost: Sendable, Equatable {
	public let hostname: String
	public let address: IPAddress

	public func endpoint(port: UInt16) -> SocketEndpoint {
		SocketEndpoint(address: address, port: port)
	}
}
