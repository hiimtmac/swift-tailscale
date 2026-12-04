// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

struct UDPSocketState: ~Copyable {
	let local: UDPEndpoint
	/// A forwarded flow's client; such a socket accepts only its datagrams.
	var remote: UDPEndpoint?
	let generation: UInt64
	var closed = false
	var received: UDPBuffer
	var transmitted: UDPBuffer

	init(
		local: UDPEndpoint,
		generation: UInt64,
		configuration: NetstackConfiguration
	) {
		self.local = local
		self.generation = generation
		received = UDPBuffer(
			byteCapacity: configuration.udpBufferSize,
			messageCapacity: configuration.udpMessageCount
		)
		transmitted = UDPBuffer(
			byteCapacity: configuration.udpBufferSize,
			messageCapacity: configuration.udpMessageCount
		)
	}

	func accepts(_ destination: UDPEndpoint, from source: UDPEndpoint) -> Bool {
		// SocketAddr binds retain Some(address), even for an unspecified address.
		// smoltcp permits broadcast/multicast regardless of the bound address family.
		// The flow check runs last, so it costs nothing for sockets on other ports.
		local.port == destination.port
			&& (local.address == destination.address
				|| destination.address.stackBroadcast || destination.address.stackMulticast)
			&& (remote == nil || remote == source)
	}

	mutating func close() {
		closed = true
		received = UDPBuffer(byteCapacity: 0, messageCapacity: 0)
		transmitted = UDPBuffer(byteCapacity: 0, messageCapacity: 0)
	}
}
