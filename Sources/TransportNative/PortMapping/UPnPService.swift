// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// One service of a gateway that can create port mappings.
package struct UPnPService: Equatable, Sendable {
	/// The supported service types, in Go's order of preference.
	package enum Kind: String, CaseIterable, Sendable {
		case ip2 = "urn:schemas-upnp-org:service:WANIPConnection:2"
		case ip1 = "urn:schemas-upnp-org:service:WANIPConnection:1"
		case ppp1 = "urn:schemas-upnp-org:service:WANPPPConnection:1"
		// Deprecated in 2015 and still used by older devices.
		case legacyPPP1 = "urn:dslforum-org:service:WANPPPConnection:1"
		case legacyIP1 = "urn:dslforum-org:service:WANIPConnection:1"
	}

	package let kind: Kind
	package let controlURL: UPnPURL

	/// Services in a device description, most preferred type first and then in
	/// document order. Services whose control URL is unusable are left out.
	///
	/// Every control URL keeps the host of `location`, the gateway, whatever the
	/// description says: it must not direct requests at another device.
	package static func services(
		in description: Span<UInt8>,
		from location: UPnPURL
	) throws(XMLReaderError) -> [UPnPService] {
		let root = try XMLElement(document: description)
		guard root.name == "root", let device = root.first("device") else { return [] }
		var base = location
		if let text = root.first("URLBase")?.text, !text.isEmpty {
			guard let url = UPnPURL(text) else { return [] }
			base = url
		}
		var found: [UPnPService] = []
		// Depth first, each device's services before its child devices.
		var pending = [device]
		while let device = pending.popLast() {
			for list in device.children where list.name == "serviceList" {
				for service in list.children where service.name == "service" {
					guard let kind = (service.first("serviceType")?.text).flatMap(Kind.init),
						var url = (service.first("controlURL")?.text).flatMap(base.resolving)
					else { continue }
					url.host = location.host
					found.append(UPnPService(kind: kind, controlURL: url))
				}
			}
			for list in device.children.reversed() where list.name == "deviceList" {
				pending += list.children.filter { $0.name == "device" }.reversed()
			}
		}
		return Kind.allCases.flatMap { kind in found.filter { $0.kind == kind } }
	}
}
