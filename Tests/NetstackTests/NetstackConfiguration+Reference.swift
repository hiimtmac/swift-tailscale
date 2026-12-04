// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

@testable import Netstack

extension NetstackConfiguration {
	/// smoltcp 0.14.0 / tailscale-rs v0.7.1 unbounded queues and listeners, for
	/// tests that assert the reference behavior N10 and N11 replace by default.
	static var unboundedReference: Self {
		var configuration = Self()
		configuration.inputPacketLimit = nil
		configuration.outputPacketHighWater = nil
		configuration.tcpListenBacklog = nil
		configuration.tcpSynACKRetries = nil
		return configuration
	}
}
