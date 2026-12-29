// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Go counterpart: tailscale.com v1.106.3 types/netmap/netmap.go
// (`GetVIPServiceIPMap`, `GetIPVIPServiceMap`) and tailcfg/tailcfg.go
// (`ServiceIPMappings`).

import Compatibility
package import BART

extension NodeCapability {
	/// `ServiceHost`: the addresses of the Tailscale Services this node may
	/// host, `{"svc:name": ["100.x.y.z", "fd7a:…"]}`.
	package static let serviceHost = Self("service-host")
}

extension Node {
	/// The Service addresses in this node's `service-host` capability, by
	/// Service name. As Go's `GetVIPServiceIPMap`, anything but exactly one
	/// well-formed value gives none.
	package var serviceHostAddresses: [String: [IPAddressText]] {
		guard let values = capMap.values[NodeCapability.serviceHost.name], values.count == 1 else { return [:] }
		let text = values[0].text
		do {
			return try ControlJSON.decode([String: [IPAddressText]].self, from: ContiguousUTF8(text).utf8Span.span)
		} catch {
			// Go ignores a value it cannot decode.
			return [:]
		}
	}
}

extension Node {
	/// Each Service address with its Service's name, as Go's
	/// `GetIPVIPServiceMap` reverses the mapping. An address listed for two
	/// Services keeps the name that sorts last, where Go keeps an arbitrary one.
	package var serviceAddressNames: [IPAddress: String] {
		var names: [IPAddress: String] = [:]
		for (name, addresses) in serviceHostAddresses.sorted(by: { $0.key < $1.key }) {
			for address in addresses { names[address.address] = name }
		}
		return names
	}
}
