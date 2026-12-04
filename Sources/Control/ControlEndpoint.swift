// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

package import PlatformFoundation

/// Paths follow Go's `serverURL + "/machine/…"` (`direct.go`): the configured
/// base path is kept for key, registration and map requests. Rust resolved the
/// latter two as RFC relative references, which dropped a base path without a
/// trailing slash (CR5).
package struct ControlEndpoint: Sendable {
	package let url: URL
	package let host: String
	package let port: Int
	package let authority: String
	package let usesTLS: Bool
	package let registrationPath: String
	package let mapPath: String
	/// Go appends `/key` to the configured URL (`direct.go`), keeping its scheme,
	/// port and base path. Rust always fetched `https://host/key`, which failed for
	/// plain-HTTP control servers; reference difference CR5, described in
	/// the ControlNative ConnectingAndRegistering article.
	package let keyPath: String

	package init(_ text: String) throws(RegistrationError) {
		guard let url = URL(string: text, encodingInvalidCharacters: false),
			let scheme = url.scheme?.lowercased(), ["http", "https"].contains(scheme),
			let rawHost = url.host(), !rawHost.isEmpty
		else { throw .invalidURL }
		let defaultPort = scheme == "https" ? 443 : 80
		let port = url.port ?? defaultPort
		guard (1...65535).contains(port) else { throw .invalidURL }
		self.url = url
		host = rawHost.hasPrefix("[") ? String(rawHost.dropFirst().dropLast()) : rawHost
		self.port = port
		let authorityHost = rawHost.contains(":") && !rawHost.hasPrefix("[") ? "[\(rawHost)]" : rawHost
		// Rust's URL type normalizes explicit default ports out of the authority.
		authority = authorityHost + (port == defaultPort ? "" : ":\(port)")
		usesTLS = scheme == "https"
		var base = url.path(percentEncoded: true)
		while base.hasSuffix("/") { base.removeLast() }
		// Go concatenates, so a trailing slash would give "//"; trimming it keeps
		// the same base without the empty segment.
		registrationPath = base + "/machine/register"
		mapPath = base + "/machine/map"
		keyPath = base + "/key"
	}
}
