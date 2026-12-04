// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import Control

extension RelayRegion {
	/// The native relay configuration, interpreting address fields as Go's DERP
	/// client and netcheck do: an empty IP means DNS, an IP of the right family
	/// is used directly and anything else ("none") disables that family. A STUN
	/// port of 0 means 3478 and -1 disables STUN; a DERP port of 0 means 443.
	/// Nodes with unusable port numbers cannot be dialed and are omitted.
	package var derpRegion: DerpRegion {
		var region = DerpRegion()
		region.id = Int(regionID)
		region.code = regionCode
		region.name = regionName
		region.nodes = nodes.compactMap { node -> DerpServer? in
			guard !node.stunOnly, (0...65535).contains(node.derpPort) else { return nil }
			var server = DerpServer()
			server.name = node.name
			server.regionId = Int(node.regionID)
			server.hostname = node.hostName
			server.certName = node.certName
			server.ipv4 = Self.usage(node.ipv4)
			server.ipv6 = Self.usage(node.ipv6)
			switch node.stunPort {
			case 0:
				server.stunPort = .port(3478)
			case 1...65535:
				server.stunPort = .port(UInt16(node.stunPort))
			default:
				server.stunPort = .disabled
			}
			server.derpPort = UInt16(node.derpPort)
			server.insecureForTests = node.insecureForTests
			return server
		}
		return region
	}

	package var derpMap: DerpMap {
		var map = DerpMap()
		map.regions = [Int(regionID): derpRegion]
		return map
	}

	private static func usage<Family: IPFamily>(_ text: String) -> DerpIPUsage<Family> {
		guard !text.isEmpty else {
			return .useDNS
		}
		do {
			let address = try IPAddressText(text)
			return address.isIPv4 == Family.isIPv4 && address.zone.isEmpty ? .fixed(address) : .disabled
		} catch {
			// Go's DERP dialer cannot parse it either and skips that family.
			return .disabled
		}
	}
}
