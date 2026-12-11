// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Proxy selection after tailscale.com feature/useproxy and net/tshttpproxy at
// 6a92f86aceb2 (golang.org/x/net v0.62.0 http/httpproxy for HTTP CONNECT
// proxies, and x/net/proxy for ALL_PROXY SOCKS5 dials).
import BART
import Control
import PlatformFoundation

/// A proxy named by the environment: `scheme://[user[:password]@]host[:port]`.
package struct ProxyURL: Sendable, Equatable {
	package var scheme: String
	package var host: String
	/// The URL's port, if it names one.
	package var port: Int?
	package var username: String?
	/// Go's `url.User.Password()`: nil when the user part has no `:`.
	package var password: String?

	package init(
		scheme: String,
		host: String,
		port: Int? = nil,
		username: String? = nil,
		password: String? = nil
	) {
		self.scheme = scheme
		self.host = host
		self.port = port
		self.username = username
		self.password = password
	}

	/// x/net httpproxy `parseProxy`: a value without a scheme and host is
	/// retried as `http://value`.
	package init?(environment value: String) {
		guard !value.isEmpty else { return nil }
		if let parsed = Self(strict: value) {
			self = parsed
		} else if let parsed = Self(strict: "http://" + value) {
			self = parsed
		} else {
			return nil
		}
	}

	fileprivate init?(strict text: String) {
		guard let separator = Self.schemeSeparator(text) else { return nil }
		let scheme = text[..<separator].lowercased()
		guard let first = scheme.first, first.isLetter, scheme.allSatisfy(Self.isSchemeCharacter) else { return nil }
		var rest = text[text.index(separator, offsetBy: 3)...]
		if let end = rest.firstIndex(where: { $0 == "/" || $0 == "?" || $0 == "#" }) { rest = rest[..<end] }
		var username: String?
		var password: String?
		if let at = rest.lastIndex(of: "@") {
			let user = rest[..<at]
			rest = rest[rest.index(after: at)...]
			if let colon = user.firstIndex(of: ":") {
				guard let name = Self.unescape(user[..<colon]),
					let secret = Self.unescape(user[user.index(after: colon)...])
				else { return nil }
				username = name
				password = secret
			} else {
				guard let name = Self.unescape(user) else { return nil }
				username = name
			}
		}
		var host: Substring
		var port: Int?
		if rest.hasPrefix("[") {
			guard let close = rest.firstIndex(of: "]") else { return nil }
			host = rest[rest.index(after: rest.startIndex)..<close]
			let after = rest[rest.index(after: close)...]
			if !after.isEmpty {
				guard after.hasPrefix(":") else { return nil }
				let digits = after.dropFirst()
				if !digits.isEmpty {
					guard let value = Int(digits), (0...65535).contains(value) else { return nil }
					port = value
				}
			}
		} else if let colon = rest.lastIndex(of: ":") {
			host = rest[..<colon]
			let digits = rest[rest.index(after: colon)...]
			if !digits.isEmpty {
				guard digits.allSatisfy(\.isNumber), let value = Int(digits), (0...65535).contains(value) else {
					return nil
				}
				port = value
			}
		} else {
			host = rest
		}
		guard !host.isEmpty else { return nil }
		self.init(scheme: scheme, host: String(host), port: port, username: username, password: password)
	}

	/// The index of the first `://`.
	private static func schemeSeparator(_ text: String) -> String.Index? {
		var index = text.startIndex
		while index < text.endIndex {
			if text[index...].hasPrefix("://") { return index }
			index = text.index(after: index)
		}
		return nil
	}

	private static func isSchemeCharacter(_ character: Character) -> Bool {
		character.isLetter || character.isNumber || character == "+" || character == "-" || character == "."
	}

	/// Percent-decoding as Go's `url.Parse` applies to user information.
	private static func unescape(_ text: Substring) -> String? {
		var bytes: [UInt8] = []
		var iterator = text.utf8.makeIterator()
		while let byte = iterator.next() {
			guard byte == UInt8(ascii: "%") else {
				bytes.append(byte)
				continue
			}
			guard let high = iterator.next().flatMap(hexValue), let low = iterator.next().flatMap(hexValue) else {
				return nil
			}
			bytes.append(high << 4 | low)
		}
		return String(validating: bytes, as: UTF8.self)
	}

	private static func hexValue(_ byte: UInt8) -> UInt8? {
		switch byte {
		case UInt8(ascii: "0")...UInt8(ascii: "9"): byte - UInt8(ascii: "0")
		case UInt8(ascii: "a")...UInt8(ascii: "f"): byte - UInt8(ascii: "a") + 10
		case UInt8(ascii: "A")...UInt8(ascii: "F"): byte - UInt8(ascii: "A") + 10
		default: nil
		}
	}

	/// tshttpproxy `GetAuthHeader`: Basic credentials when the URL names a
	/// user and a password; nil otherwise.
	package var basicAuthorization: String? {
		guard let username, !username.isEmpty, let password else { return nil }
		return "Basic " + Data((username + ":" + password).utf8).base64EncodedString()
	}
}

/// The proxies Go's DERP and control clients would use, read once from the
/// environment. Control over plain HTTP also forwards through `http_proxy`.
///
/// - An HTTP CONNECT proxy, from `https_proxy`/`HTTPS_PROXY` for DERP's https
///   requests, with `no_proxy`/`NO_PROXY` (x/net httpproxy). Go's derphttp
///   then tunnels to the node's host name; an `https` proxy URL is reached over
///   TLS.
/// - Otherwise a SOCKS5 proxy for every TCP dial, from `ALL_PROXY`/`all_proxy`
///   with `NO_PROXY`/`no_proxy` (x/net/proxy `FromEnvironment` and `PerHost`).
///
/// Windows and Apple system proxy settings are not read.
package struct ProxyConfiguration: Sendable, Equatable {
	package var httpsProxy: ProxyURL?
	package var httpProxy: ProxyURL?
	package var allProxy: ProxyURL?
	package var noProxy: String
	package var allNoProxy: String

	package init(
		httpsProxy: ProxyURL? = nil,
		httpProxy: ProxyURL? = nil,
		allProxy: ProxyURL? = nil,
		noProxy: String = "",
		allNoProxy: String? = nil
	) {
		self.httpsProxy = httpsProxy
		self.httpProxy = httpProxy
		self.allProxy = allProxy
		self.noProxy = noProxy
		self.allNoProxy = allNoProxy ?? noProxy
	}

	/// The environment's proxies, with each library's variable precedence:
	/// x/net httpproxy reads the lowercase name first, x/net/proxy the uppercase.
	package init(environment: [String: String]) {
		func any(_ names: String...) -> String {
			names.lazy.compactMap { environment[$0] }.first { !$0.isEmpty } ?? ""
		}
		// x/net/proxy accepts only socks5 and socks5h; anything else dials directly.
		let all = ProxyURL(socksEnvironment: any("ALL_PROXY", "all_proxy"))
		self.init(
			httpsProxy: ProxyURL(environment: any("https_proxy", "HTTPS_PROXY")),
			// Go refuses HTTP_PROXY in a CGI environment (golang.org/s/cgihttpproxy).
			httpProxy: environment["REQUEST_METHOD"].map(\.isEmpty) ?? true
				? ProxyURL(environment: any("http_proxy", "HTTP_PROXY")) : nil,
			allProxy: all,
			noProxy: any("no_proxy", "NO_PROXY"),
			allNoProxy: any("NO_PROXY", "no_proxy")
		)
	}

	/// The current process's environment, read when called.
	package static var processEnvironment: ProxyConfiguration {
		ProxyConfiguration(environment: ProcessInfo.processInfo.environment)
	}

	package var isEmpty: Bool { httpsProxy == nil && httpProxy == nil && allProxy == nil }

	/// x/net httpproxy `ProxyFunc` for `scheme://host[:port]`: the proxy unless
	/// the host is `localhost`, a loopback address or matched by `no_proxy`.
	package func httpProxy(scheme: String, host: String, port: Int? = nil) -> ProxyURL? {
		guard let proxy = scheme == "https" ? httpsProxy : scheme == "http" ? httpProxy : nil else { return nil }
		let port = port ?? (scheme == "https" ? 443 : 80)
		return Self.usesHTTPProxy(host: host, port: port, noProxy: noProxy) ? proxy : nil
	}

	/// x/net/proxy `PerHost`: the SOCKS5 proxy for a dial to `host`, an IP
	/// address or a name, unless `NO_PROXY` bypasses it.
	package func socksProxy(host: String) -> ProxyURL? {
		guard let allProxy else { return nil }
		return Self.bypassesSOCKS(host: host, noProxy: allNoProxy) ? nil : allProxy
	}

	// x/net httpproxy `useProxy`.
	static func usesHTTPProxy(host rawHost: String, port: Int, noProxy: String) -> Bool {
		let host = rawHost.trimmingWhitespace.lowercased()
		if host == "localhost" { return false }
		let address = Self.address(host)
		if let address, Self.isLoopback(address) { return false }
		for entry in noProxy.split(separator: ",", omittingEmptySubsequences: false) {
			let pattern = entry.trimmingWhitespace.lowercased()
			if pattern.isEmpty { continue }
			if pattern == "*" { return false }
			if let prefix = Self.prefix(pattern) {
				if let address, prefix.contains(address) { return false }
				continue
			}
			var patternHost = pattern
			var patternPort: Int?
			if let (splitHost, splitPort) = splitHostPort(pattern) {
				if splitHost.isEmpty { continue }
				patternHost = splitHost
				patternPort = Int(splitPort)
				if patternPort == nil, !splitPort.isEmpty { continue }
			}
			if let ip = Self.address(patternHost) {
				if let address, address == ip, patternPort == nil || patternPort == port { return false }
				continue
			}
			if patternHost.hasPrefix("*.") { patternHost.removeFirst() }
			let matchesHost = !patternHost.hasPrefix(".")
			if matchesHost { patternHost = "." + patternHost }
			// Domain patterns never match IP addresses.
			guard address == nil else { continue }
			if host.hasSuffix(patternHost) || (matchesHost && host == patternHost.dropFirst()) {
				if patternPort == nil || patternPort == port { return false }
			}
		}
		return true
	}

	// x/net/proxy `PerHost.dialerForRequest` over `AddFromString`.
	static func bypassesSOCKS(host: String, noProxy: String) -> Bool {
		let address = Self.address(host)
		for entry in noProxy.split(separator: ",") {
			let pattern = entry.trimmingWhitespace
			if pattern.isEmpty { continue }
			if pattern.contains("/") {
				if let prefix = Self.prefix(pattern), let address, prefix.contains(address) { return true }
				continue
			}
			if let ip = Self.address(pattern) {
				if let address, address == ip { return true }
				continue
			}
			// Names never bypass for an IP address dial.
			guard address == nil else { continue }
			if pattern.hasPrefix("*.") {
				var zone = String(pattern.dropFirst())
				if zone.hasSuffix(".") { zone.removeLast() }
				if !zone.hasPrefix(".") { zone = "." + zone }
				if host.hasSuffix(zone) || host == zone.dropFirst() { return true }
				continue
			}
			var name = pattern
			if name.hasSuffix(".") { name.removeLast() }
			if name == host { return true }
		}
		return false
	}

	private static func address(_ text: String) -> IPAddress? {
		try? IPAddressText(text).address
	}

	private static func prefix(_ text: String) -> IPPrefix? {
		try? IPPrefixText(text).prefix
	}

	/// Go `net.IP.IsLoopback`: 127.0.0.0/8, also IPv4-mapped, or ::1.
	private static func isLoopback(_ address: IPAddress) -> Bool {
		switch address {
		case .v4(let bytes): return bytes[0] == 127
		case .v6(let bytes):
			let mapped = (0..<10).allSatisfy { bytes[$0] == 0 } && bytes[10] == 0xff && bytes[11] == 0xff
			if mapped { return bytes[12] == 127 }
			return (0..<15).allSatisfy { bytes[$0] == 0 } && bytes[15] == 1
		}
	}

	/// Go `net.SplitHostPort` for `host:port` and `[host]:port`; nil without a port.
	private static func splitHostPort(_ text: String) -> (String, String)? {
		if text.hasPrefix("[") {
			guard let close = text.firstIndex(of: "]") else { return nil }
			let after = text[text.index(after: close)...]
			guard after.hasPrefix(":") else { return nil }
			return (String(text[text.index(after: text.startIndex)..<close]), String(after.dropFirst()))
		}
		guard let colon = text.lastIndex(of: ":"), text.firstIndex(of: ":") == colon else { return nil }
		return (String(text[..<colon]), String(text[text.index(after: colon)...]))
	}
}

extension ProxyURL {
	/// x/net/proxy `FromURL`: only `socks5` and `socks5h` (port 1080 by default).
	fileprivate init?(socksEnvironment value: String) {
		guard !value.isEmpty, let parsed = Self(strict: value), parsed.scheme == "socks5" || parsed.scheme == "socks5h"
		else { return nil }
		self = parsed
	}

	/// The port Go dials: the URL's, else the scheme's default.
	package var effectivePort: Int {
		if let port { return port }
		switch scheme {
		case "https": return 443
		case "socks5", "socks5h": return 1080
		default: return 80
		}
	}
}

extension StringProtocol {
	fileprivate var trimmingWhitespace: String {
		String(drop { $0 == " " || $0 == "\t" }.reversed().drop { $0 == " " || $0 == "\t" }.reversed())
	}
}
