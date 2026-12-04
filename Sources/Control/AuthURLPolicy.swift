// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import PlatformFoundation

/// Whether a control-supplied login URL may be shown to the application, as Go
/// decides before telling a client to open a browser. The URL still serves as
/// the registration followup either way; only what the app is asked to open is
/// gated. Approved Go-led difference CR7: tailscale-rs passes any absolute URL.
package enum AuthURLPolicy {
	package static func allows(
		_ text: String,
		controlURL: String
	) -> Bool {
		guard !text.isEmpty, let url = URL(string: text, encodingInvalidCharacters: false) else { return false }
		var server = controlURL
		while server.hasSuffix("/") { server.removeLast() }
		if server == "https://login.tailscale.com" || server == "https://controlplane.tailscale.com" {
			// Tailscale's own control plane only sends tailscale.com login pages.
			guard let host = url.host?.lowercased(), host == "tailscale.com" || host.hasSuffix(".tailscale.com")
			else { return false }
		}
		switch url.scheme?.lowercased() {
		case "https": return true
		// A plain-HTTP control server (likely a development server) may send http.
		case "http": return server.hasPrefix("http://")
		default: return false
		}
	}
}
