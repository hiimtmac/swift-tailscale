// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// A SOAP call to a gateway service. The envelope is laid out as goupnp writes
/// it, because some routers reject equivalent XML.
package struct UPnPAction: Sendable {
	package let name: String
	package let arguments: [(name: String, value: String)]

	package static let externalAddress = UPnPAction(name: "GetExternalIPAddress", arguments: [])
	package static let status = UPnPAction(name: "GetStatusInfo", arguments: [])

	/// Asks for a UDP mapping. `choosesPort` uses the version 2 action with
	/// which a gateway answers a conflict by picking another port. `lifetime`
	/// zero asks for a permanent mapping.
	package static func map(
		externalPort: UInt16,
		internalPort: UInt16,
		client: String,
		lifetime: UInt32,
		choosesPort: Bool
	) -> UPnPAction {
		UPnPAction(
			name: choosesPort ? "AddAnyPortMapping" : "AddPortMapping",
			arguments: [
				("NewRemoteHost", ""), ("NewExternalPort", String(externalPort)),
				// Some routers reject a lowercase protocol.
				("NewProtocol", "UDP"), ("NewInternalPort", String(internalPort)), ("NewInternalClient", client),
				("NewEnabled", "1"), ("NewPortMappingDescription", "tailscale-portmap"),
				("NewLeaseDuration", String(lifetime)),
			]
		)
	}

	package static func unmap(externalPort: UInt16) -> UPnPAction {
		UPnPAction(
			name: "DeletePortMapping",
			arguments: [("NewRemoteHost", ""), ("NewExternalPort", String(externalPort)), ("NewProtocol", "UDP")]
		)
	}

	package static func entry(externalPort: UInt16) -> UPnPAction {
		UPnPAction(name: "GetSpecificPortMappingEntry", arguments: unmap(externalPort: externalPort).arguments)
	}

	package func body(for kind: UPnPService.Kind) -> [UInt8] {
		// No name or value here needs escaping: they are literals, numbers and addresses.
		let fields = arguments.map { "<\($0.name)>\($0.value)</\($0.name)>" }.joined()
		return Array(
			("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
				+ "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" "
				+ "s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body>"
				+ "<u:\(name) xmlns:u=\"\(kind.rawValue)\">\(fields)</u:\(name)></s:Body></s:Envelope>").utf8
		)
	}

	package func request(to service: UPnPService) -> PortMappingHTTPRequest {
		PortMappingHTTPRequest(
			url: service.controlURL,
			action: ("\"\(service.kind.rawValue)#\(name)\"", body(for: service.kind))
		)
	}

	/// The response element inside a SOAP envelope, or the fault it carries.
	package static func result(
		status: Int,
		body: Span<UInt8>
	) throws(UPnPError) -> XMLElement {
		let envelope: XMLElement
		do {
			envelope = try XMLElement(document: body)
		} catch {
			throw .invalidResponse
		}
		guard envelope.name == "Envelope", let body = envelope.first("Body") else { throw .invalidResponse }
		if let fault = body.first("Fault") {
			// Gateways normally send a fault with HTTP status 500.
			let code = fault.first("detail")?.first("UPnPError")?.first("errorCode").flatMap { Int($0.text) }
			throw .fault(code: code)
		}
		guard status == 200, let result = body.children.first else { throw .invalidResponse }
		return result
	}
}

package enum UPnPError: Error, Equatable, Sendable {
	case unreachable
	case invalidResponse
	case fault(code: Int?)
	/// The device offers no service that can create mappings.
	case noService
	/// The gateway reported an external address that peers could never reach.
	case unusableAddress
}
