// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// The DoH URL forms Go's forwarder accepts: `http://` for an exit node's peer
// API (over WireGuard) and `https://`, as net/url.Parse reads them.
package import BART
import Control

/// A parsed `http://` or `https://` DoH URL.
package struct DoHTarget: Sendable, Equatable {
	package let url: String
	package let host: String
	package let port: UInt16
	/// Path and query, sent as the request target.
	package let path: String
	/// The host as an address, when it is an IP literal.
	package let literal: IPAddress?

	package init?(_ url: String, secure: Bool) {
		let scheme = secure ? "https://" : "http://"
		guard url.hasPrefix(scheme) else { return nil }
		let rest = url.dropFirst(scheme.count)
		let authorityEnd = rest.firstIndex(where: { $0 == "/" || $0 == "?" }) ?? rest.endIndex
		let authority = rest[..<authorityEnd]
		var path = String(rest[authorityEnd...])
		if path.isEmpty { path = "/" } else if path.first == "?" { path = "/" + path }
		var host = authority[...]
		defaultPort = secure ? 443 : 80
		var port = defaultPort
		if host.first == "[" {
			guard let close = host.firstIndex(of: "]") else { return nil }
			let after = host[host.index(after: close)...]
			host = host[host.index(after: host.startIndex)..<close]
			if !after.isEmpty {
				guard after.first == ":", let parsed = UInt16(after.dropFirst()) else { return nil }
				port = parsed
			}
		} else if let colon = host.lastIndex(of: ":") {
			guard let parsed = UInt16(host[host.index(after: colon)...]) else { return nil }
			port = parsed
			host = host[..<colon]
		}
		guard !host.isEmpty, port != 0, !authority.contains("@") else { return nil }
		self.url = url
		self.host = String(host)
		self.port = port
		self.path = path
		// A host that does not parse is a name, not an IP literal.
		literal = (try? IPAddressText(String(host))).flatMap { $0.zone.isEmpty ? $0.address : nil }
	}

	package let defaultPort: UInt16

	/// The `Host` header value: the port only when it is not the scheme's default.
	package var hostHeader: String {
		let shown = literal.map { $0.isIPv4 ? host : "[\(host)]" } ?? host
		return port == defaultPort ? shown : "\(shown):\(port)"
	}
}
