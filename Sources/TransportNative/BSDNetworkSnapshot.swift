// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

enum BSDNetworkSnapshot {
	static func decode(
		routes: Span<UInt8>,
		interfaces: Span<UInt8>
	) throws(NetworkMonitorError) -> NetworkState {
		let routeMessages = try BSDMessage.parseDump(routes)
		let interfaceMessages = try BSDMessage.parseDump(interfaces)
		var replacement = NetworkState(strongDeleteConsistency: false)
		for message in routeMessages {
			if let event = message.event { replacement.apply(event) }
		}
		for message in interfaceMessages {
			if case .interfaceUpsert(let value) = message.event {
				replacement.apply(.interfaceUpsert(value))
			}
		}
		for message in interfaceMessages {
			if case .addressUpsert(let id, let value) = message.event, replacement.interfaces[id] != nil {
				replacement.apply(.addressUpsert(id, value))
			}
		}
		return replacement
	}
}
