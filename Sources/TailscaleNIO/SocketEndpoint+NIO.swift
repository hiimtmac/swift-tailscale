// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import NIOCore
import Tailscale

extension SocketEndpoint {
	func nioAddress(includingHost: Bool) throws(any Error) -> SocketAddress {
		let host = address.description
		let numeric = try SocketAddress(ipAddress: host, port: Int(port))
		guard includingHost else { return numeric }
		// NIO's numeric initializer leaves the separate host label empty.
		// gRPC uses that label for its peer strings. Populate it without DNS,
		// using NIO's safe value initializers; ordinary bridge users retain
		// their existing allocation behavior.
		switch numeric {
		case .v4(let address): return SocketAddress(address.address, host: host)
		case .v6(let address): return SocketAddress(address.address, host: host)
		case .unixDomainSocket: preconditionFailure("An IP endpoint cannot be a Unix socket")
		}
	}
}
