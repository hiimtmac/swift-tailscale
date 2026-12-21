// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Go counterparts: tailscale.com v1.106.3 tsnet/tsnet.go (`advertiseService`,
// `decrementServiceAdvertisementLocked`, `ServiceListener.cleanServeConfig`)
// and ipn/ipnlocal/serve.go (`vipServicesFromPrefsLocked`).

import Control

/// The Tailscale Services this node hosts: the ports with an open listener
/// for each Service it has listened for. Go's tsnet keeps the same state as
/// its advertised-Services preference (one count per listener) and the
/// serve configuration's TCP handlers.
struct ServiceHosting: Sendable {
	/// A Service whose last listener closed keeps an empty entry, as Go's
	/// serve configuration keeps the Service with no handlers.
	private var ports: [String: Set<UInt16>] = [:]

	/// Records a listener; false when the port already has one (Go's "a
	/// Service handler already exists for this port").
	mutating func open(
		_ service: String,
		port: UInt16
	) -> Bool {
		ports[service, default: []].insert(port).inserted
	}

	mutating func close(
		_ service: String,
		port: UInt16
	) {
		ports[service]?.remove(port)
	}

	/// The list Go reports to control, sorted by name: a Service is active
	/// while it has a listener.
	var services: [VIPService] {
		ports.keys.sorted().map { name in
			let open = ports[name]!
			return VIPService(name: name, tcpPorts: VIPService.ranges(of: open), active: !open.isEmpty)
		}
	}
}
