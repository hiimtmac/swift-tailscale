// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control

/// A plain HTTP URL with a numeric host. Gateways are named by address, so
/// port mapping never performs a DNS lookup on a device's behalf.
package struct UPnPURL: Equatable, Sendable {
	/// Canonical address text. Keeping text instead of the 128-bit address also
	/// avoids a compiler bug; see docs/KNOWN-ISSUES.md, "async wide arguments".
	package var host: String
	package let port: UInt16
	/// The path and query, starting with a slash.
	package let target: String

	package init?(_ text: String) {
		guard text.prefix(7).lowercased() == "http://" else { return nil }
		let rest = text.dropFirst(7)
		let authority = rest.prefix { $0 != "/" && $0 != "?" && $0 != "#" }
		let target = rest.dropFirst(authority.count).prefix { $0 != "#" }
		// The target is written into a request line, so it must stay on it.
		guard target.utf8.allSatisfy({ $0 > 0x20 && $0 < 0x7f }) else { return nil }
		let address: IPAddressText
		if let socket = try? SocketAddressText(String(authority)) {
			(address, port) = (socket.ip, socket.port)
		} else if let ip = try? IPAddressText(String(authority)), ip.isIPv4 {
			(address, port) = (ip, 80)
		} else {
			return nil
		}
		guard port != 0, address.zone.isEmpty else { return nil }
		host = address.text
		self.target = target.hasPrefix("/") ? String(target) : "/" + target
	}

	private init(
		host: String,
		port: UInt16,
		target: String
	) {
		self.host = host
		self.port = port
		self.target = target
	}

	/// Resolves a control URL as goupnp's `URLField.SetURLBase` does: a value
	/// without a scheme is a path from the root of the base's host.
	package func resolving(_ reference: String) -> UPnPURL? {
		if reference.contains("://") { return UPnPURL(reference) }
		if reference.hasPrefix("//") { return UPnPURL("http:" + reference) }
		let path = reference.prefix { $0 != "#" }
		guard path.utf8.allSatisfy({ $0 > 0x20 && $0 < 0x7f }) else { return nil }
		return UPnPURL(host: host, port: port, target: path.hasPrefix("/") ? String(path) : "/" + path)
	}

	/// The `Host` header value.
	package var authority: String { host.contains(":") ? "[\(host)]:\(port)" : "\(host):\(port)" }
}
