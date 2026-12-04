// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
import PlatformFoundation

/// Retain the reference's absolute URL defaults using the native URL implementation.
/// Web schemes normalize authority, default ports and an empty path before registration.
package enum ConfigurationURL {
	package static func parse(_ text: String) -> String? {
		// WHATWG URL parsing: trim C0 controls and spaces, then drop tab, LF and CR.
		let trimmed = text.utf8.drop(while: { $0 <= 32 }).reversed()
			.drop(while: { $0 <= 32 }).reversed().filter { ![9, 10, 13].contains($0) }
		let input = String(decoding: trimmed, as: UTF8.self)
		guard let separator = input.firstIndex(of: ":") else { return nil }
		let scheme = input[..<separator].lowercased()
		guard let first = scheme.utf8.first, (97...122).contains(first),
			scheme.utf8.allSatisfy({
				// Scheme characters: ASCII letters, digits, +, - and .
				(97...122).contains($0) || (48...57).contains($0) || [43, 45, 46].contains($0)
			})
		else { return nil }
		let defaultPorts = ["http": 80, "https": 443, "ws": 80, "wss": 443, "ftp": 21]
		var normalized = input
		if defaultPorts[scheme] != nil {
			let remainder = input[input.index(after: separator)...]
			let end = remainder.firstIndex(where: { $0 == "?" || $0 == "#" }) ?? remainder.endIndex
			let authorityAndPath = remainder[..<end].map { $0 == "\\" ? "/" : $0 }
			normalized =
				scheme + "://" + String(authorityAndPath.drop(while: { $0 == "/" }))
				+ remainder[end...]
		}
		guard let url = URL(string: normalized),
			var parts = URLComponents(url: url, resolvingAgainstBaseURL: false), parts.scheme != nil
		else { return nil }
		parts.scheme = scheme
		if let defaultPort = defaultPorts[scheme] {
			guard let host = parts.host, !host.isEmpty else { return nil }
			if let port = parts.port, !(0...65535).contains(port) { return nil }
			parts.host = host.lowercased()
			if parts.port == defaultPort { parts.port = nil }
			if parts.path.isEmpty { parts.path = "/" }
			return parts.url?.standardized.absoluteString
		}
		return parts.url?.absoluteString
	}
}
