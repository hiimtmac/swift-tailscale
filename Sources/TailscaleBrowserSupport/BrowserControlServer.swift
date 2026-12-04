// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control

/// A validated control server base URL. Browser control fetches `/key` (which
/// needs CORS for the page origin) and opens the `/ts2021` WebSocket upgrade at
/// the same authority. Credentials, queries and fragments are rejected.
struct BrowserControlServer: Equatable, Sendable {
	/// `host` or `host:port`, also used as the HTTP/2 `:authority`.
	let authority: String
	/// Empty, or a path prefix such as `/tailscale` without a trailing slash.
	let path: String
	let secure: Bool

	var keyURL: String {
		(secure ? "https://" : "http://") + authority + path + "/key?v=\(CapabilityVersion.current.rawValue)"
	}
	var socketURL: String { (secure ? "wss://" : "ws://") + authority + path + "/ts2021" }

	func loginError(_ url: String) -> BrowserClientError {
		let scheme = secure ? "https://" : "http://"
		let host = secure && authority.hasSuffix(":443") ? String(authority.dropLast(4)) : authority
		guard AuthURLPolicy.allows(url, controlURL: scheme + host) else { return .authenticationRejected }
		return .needsLogin(url: url)
	}

	init?(_ text: String) {
		let secure: Bool
		let rest: Substring
		if text.hasPrefix("https://") {
			secure = true
			rest = text.dropFirst(8)
		} else if text.hasPrefix("http://") {
			secure = false
			rest = text.dropFirst(7)
		} else {
			return nil
		}
		guard !rest.contains(where: { "?#@\\ ".contains($0) || $0.isWhitespace }) else { return nil }
		let slash = rest.firstIndex(of: "/") ?? rest.endIndex
		let authority = String(rest[..<slash]).lowercased()
		var path = String(rest[slash...])
		while path.hasSuffix("/") { path.removeLast() }
		guard
			path.split(separator: "/", omittingEmptySubsequences: false).dropFirst().allSatisfy({ segment in
				!segment.isEmpty && segment != "." && segment != ".."
					&& segment.utf8.allSatisfy {
						(65...90).contains($0) || (97...122).contains($0) || (48...57).contains($0)
							|| [45, 46, 95, 126].contains($0)  // '-', '.', '_', '~'.
					}
			})
		else { return nil }
		let host: Substring
		var port: Substring?
		if authority.hasPrefix("[") {
			guard let close = authority.firstIndex(of: "]") else { return nil }
			host = authority[...close]
			let after = authority[authority.index(after: close)...]
			if !after.isEmpty {
				guard after.hasPrefix(":") else { return nil }
				port = after.dropFirst()
			}
			guard host == "[::1]" else { return nil }
		} else {
			let parts = authority.split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false)
			host = parts[0]
			port = parts.count == 2 ? parts[1] : nil
			guard BrowserPeerDirectory.validHostname(String(host)) else { return nil }
		}
		if let port {
			guard let value = Int(port), (1...65535).contains(value), String(value) == port else { return nil }
		}
		// Browsers block mixed content and plain WebSockets off loopback anyway.
		guard secure || ["localhost", "127.0.0.1", "[::1]"].contains(host) else { return nil }
		self.authority = authority
		self.path = path
		self.secure = secure
	}
}
