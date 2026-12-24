// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

/// A gateway's answer to a UPnP (SSDP) search, after Go v1.106.3
/// `net/portmapper/upnp.go`. See <doc:PortMapping>.
package struct UPnPDiscoveryResponse: Equatable, Sendable {
	/// Where the gateway serves its device description.
	package let location: String
	package let server: String
	/// The device's unique name, which ends with the device type it offers.
	package let uniqueName: String

	package init(
		location: String,
		server: String = "",
		uniqueName: String = ""
	) {
		self.location = location
		self.server = server
		self.uniqueName = uniqueName
	}

	/// Reads an HTTP response carried in one datagram.
	package init?(datagram: some Collection<UInt8>) {
		guard let text = String(validating: datagram, as: UTF8.self) else { return nil }
		// Swift treats CRLF as one newline character.
		let lines = text.split(omittingEmptySubsequences: false, whereSeparator: \.isNewline)
		let status = lines[0].split(separator: " ")
		guard status.count >= 2, status[0].hasPrefix("HTTP/1."), Int(status[1]) != nil else { return nil }
		var fields: [String: String] = [:]
		for line in lines.dropFirst() {
			if line.isEmpty { break }
			guard let colon = line.firstIndex(of: ":") else { return nil }
			let name = line[..<colon].lowercased()
			// Like Go's `Header.Get`, the first of a repeated field wins.
			guard fields[name] == nil else { continue }
			let value = line[line.index(after: colon)...]
			fields[name] = String(value.drop(while: \.isWhitespace).reversed().drop(while: \.isWhitespace).reversed())
		}
		self.init(
			location: fields["location"] ?? "",
			server: fields["server"] ?? "",
			uniqueName: fields["usn"] ?? ""
		)
	}

	package static let port = 1900
	package static let multicastAddress = "239.255.255.250"

	/// Finds every UPnP device. Many routers also answer it at their own address.
	package static let searchAll = search("ssdp:all")
	/// Some devices answer `ssdp:all` with only a descriptor that is not the gateway's.
	package static let searchGateways = search("urn:schemas-upnp-org:device:InternetGatewayDevice:1")

	private static func search(_ target: String) -> [UInt8] {
		Array(
			("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nST: \(target)\r\n"
				+ "MAN: \"ssdp:discover\"\r\nMX: 2\r\n\r\n").utf8
		)
	}

	/// Whether a datagram describes an internet gateway, from whichever port it came.
	package static func describesGateway(_ datagram: some Collection<UInt8>) -> Bool {
		datagram.contains(Array(":InternetGatewayDevice:".utf8))
	}

	/// A stable order that prefers `InternetGatewayDevice:2` to `:1`, keeping one
	/// response per location and server.
	package static func ordered(_ responses: [Self]) -> [Self] {
		let sorted = responses.sorted {
			if $0.uniqueName != $1.uniqueName { return $0.uniqueName > $1.uniqueName }
			return ($0.location, $0.server) < ($1.location, $1.server)
		}
		return sorted.reduce(into: []) { result, response in
			if let last = result.last, last.location == response.location, last.server == response.server { return }
			result.append(response)
		}
	}
}
