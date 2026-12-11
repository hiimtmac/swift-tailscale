// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import BART
package import Compatibility
package import Transport

package import Tunnel

/// Delivers incoming cleartext IP packets using longest-prefix routing.
package struct InboundOverlayRouter: ~Copyable, Sendable {
	package enum Action: Equatable, Sendable {
		case drop
		case toOverlay(OverlayTransportID)
	}

	private var routes = Table<Action>()

	package init() {}

	@discardableResult
	package mutating func replaceRoutes(_ newRoutes: consuming Table<Action>) -> Table<Action> {
		exchange(&routes, with: newRoutes)
	}

	package func route(_ input: consuming UniqueArray<Packet>) -> PacketBatches<OverlayTransportID> {
		var packets = consume input
		var result = PacketBatches<OverlayTransportID>()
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
			if case .toOverlay(let destination) = action {
				result.append(packet, to: destination)
			}
		}
		return result
	}
}
