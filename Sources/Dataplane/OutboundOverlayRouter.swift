// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import BART
package import Compatibility
package import Transport

package import Tunnel

/// Sends local IP packets to a WireGuard peer, loops them back, or drops them.
package struct OutboundOverlayRouter: ~Copyable, Sendable {
	package enum Action: Equatable, Sendable {
		case drop
		case wireguard(Transport::PeerID)
		case loopback(OverlayTransportID)
	}

	package struct Output: ~Copyable, Sendable {
		package var toWireguard = PacketBatches<Transport::PeerID>()
		package var loopback = PacketBatches<OverlayTransportID>()
	}

	private var routes = Table<Action>()

	package init() {}

	@discardableResult
	package mutating func replaceRoutes(_ newRoutes: consuming Table<Action>) -> Table<Action> {
		exchange(&routes, with: newRoutes)
	}

	/// The installed route for `address`, without routing a packet.
	package func action(for address: IPAddress) -> Action? {
		routes.lookup(address)
	}

	package func route(_ input: consuming UniqueArray<Packet>) -> Output {
		var packets = consume input
		var result = Output()
		// Cache decisions for this immutable table only within the batch. This
		// avoids repeated tree walks without building Rust's intermediate packet groups.
		var decisions: [IPAddress: Action] = [:]
		for index in packets.indices {
			let packet = Packet.take(from: &packets[index])
			guard let address = packet.destination() else { continue }
			let action: Action
			if let cached = decisions[address] {
				action = cached
			} else {
				action = routes.lookup(address) ?? .drop
				// A lone packet cannot reuse a cached decision.
				if packets.count > 1 { decisions[address] = action }
			}
			switch action {
			case .wireguard(let peer):
				result.toWireguard.append(packet, to: peer)
			case .loopback(let destination):
				result.loopback.append(packet, to: destination)
			case .drop:
				break
			}
		}
		return result
	}
}
