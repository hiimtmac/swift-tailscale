// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// tailscale.com v1.104.5 ipn/ipnlocal/local.go validPopBrowserURLLocked (CR7).
import Testing

import Control

@Suite("Control-supplied login URLs shown to the application")
struct AuthURLPolicyTests {
	@Test(
		"Tailscale's control plane may only send https tailscale.com URLs",
		arguments: ["https://controlplane.tailscale.com/", "https://login.tailscale.com"]
	)
	func hosted(controlURL: String) {
		for url in ["https://login.tailscale.com/a/abc", "https://tailscale.com/x", "https://LOGIN.tailscale.com/a/b"] {
			#expect(AuthURLPolicy.allows(url, controlURL: controlURL), "\(url)")
		}
		for url in [
			"http://login.tailscale.com/a/abc", "https://evil.example/a", "https://tailscale.com.evil.example/",
			"javascript:alert(1)", "file:///etc/passwd", "tailscale://login", "",
		] {
			#expect(!AuthURLPolicy.allows(url, controlURL: controlURL), "\(url)")
		}
	}

	@Test("Other control servers may use any https host, and http only when control is plain http")
	func custom() {
		#expect(AuthURLPolicy.allows("https://headscale.example/register/abc", controlURL: "https://headscale.example"))
		#expect(!AuthURLPolicy.allows("http://headscale.example/register/abc", controlURL: "https://headscale.example"))
		#expect(AuthURLPolicy.allows("http://127.0.0.1:8080/register/abc", controlURL: "http://127.0.0.1:8080"))
		#expect(!AuthURLPolicy.allows("javascript:alert(1)", controlURL: "http://127.0.0.1:8080"))
		#expect(!AuthURLPolicy.allows("ftp://headscale.example/x", controlURL: "https://headscale.example"))
	}
}
