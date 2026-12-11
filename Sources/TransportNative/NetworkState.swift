// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART

/// One complete host state. Swift values give consumers stable snapshots.
/// Host configuration changes are cold paths; a scan of current routes avoids
/// maintaining a second metric index and the upstream stale-index bug.
package struct NetworkState: Equatable, Sendable {
	package private(set) var interfaces: [InterfaceID: NetworkInterface] = [:]
	package private(set) var addresses: [InterfaceID: Set<InterfaceAddress>] = [:]
	package private(set) var routes: [InterfaceID: [NetworkRoute.ID: UInt64]] = [:]
	// Weak-delete sources retain selection metadata until explicit route removal.
	private var routeInterfaces: [InterfaceID: NetworkInterface] = [:]
	package let strongDeleteConsistency: Bool

	package init(strongDeleteConsistency: Bool = true) {
		self.strongDeleteConsistency = strongDeleteConsistency
	}

	package var defaultIPv4: InterfaceID? { defaultInterface(ipv4: true) }
	package var defaultIPv6: InterfaceID? { defaultInterface(ipv4: false) }
	package var endpointCandidates: Set<EndpointCandidate> {
		var candidates: Set<EndpointCandidate> = []
		for (id, assigned) in addresses where interfaces[id]?.up == true {
			for value in assigned where EndpointCandidate.accepts(value.address) {
				candidates.insert(EndpointCandidate(interface: id, address: value.address))
			}
		}
		return candidates
	}

	@discardableResult
	package mutating func apply(_ event: NetworkEvent) -> Bool {
		switch event {
		case .interfaceUpsert(let value):
			routeInterfaces[value.id] = value
			return interfaces.updateValue(value, forKey: value.id) != value
		case .interfaceRemoved(let id):
			let removed = interfaces.removeValue(forKey: id) != nil
			guard strongDeleteConsistency else { return removed }
			// Approved 2026-10-15: perform both removals even if an earlier one changed
			// state. Short-circuiting these mutations leaves data attached to reused IDs.
			routeInterfaces.removeValue(forKey: id)
			let removedAddresses = addresses.removeValue(forKey: id) != nil
			let removedRoutes = routes.removeValue(forKey: id) != nil
			return removed || removedAddresses || removedRoutes
		case .addressUpsert(let id, let value):
			return addresses[id, default: []].insert(value).inserted
		case .addressRemoved(let id, let value):
			let removed = addresses[id]?.remove(value) != nil
			if addresses[id]?.isEmpty == true { addresses.removeValue(forKey: id) }
			return removed
		case .routeUpsert(let id, let value):
			return routes[id, default: [:]].updateValue(value.metric, forKey: value.id) != value.metric
		case .routeRemoved(let id, let value):
			let removed = routes[id]?.removeValue(forKey: value.id) != nil
			if routes[id]?.isEmpty == true { routes.removeValue(forKey: id) }
			return removed
		}
	}

	private func defaultInterface(ipv4: Bool) -> InterfaceID? {
		var best: (id: InterfaceID, metric: UInt128)?
		for (id, entries) in routes {
			guard let interface = routeInterfaces[id], interface.up else { continue }
			for (route, metric) in entries
			where route.destination.address.isIPv4 == ipv4
				&& route.destination.prefixLength == 0 && !route.gateways.isEmpty
			{
				let full = UInt128(metric) + UInt128(ipv4 ? interface.metricIPv4 : interface.metricIPv6)
				if best == nil || full < best!.metric || (full == best!.metric && id < best!.id) {
					best = (id, full)
				}
			}
		}
		return best?.id
	}
}
