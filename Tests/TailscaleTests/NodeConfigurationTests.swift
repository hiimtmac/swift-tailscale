// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Tailscale
import Testing

@Suite("tailscale::config public behavioral coverage")
struct NodeConfigurationTests {
	@Test("Root defaults retain unset hostname and unused tags")
	func defaults() {
		let configuration = NodeConfiguration()
		#expect(configuration.controlURL == "https://controlplane.tailscale.com/")
		#expect(configuration.hostname == nil)
		#expect(configuration.clientName == nil)
		#expect(configuration.tags.isEmpty)
		#expect(!configuration.ephemeral)
	}

	@Test("Environment selection preserves empty values and separates credentials")
	func environment() {
		let environment = [
			"TS_CONTROL_URL": "HTTPS://EXAMPLE.COM:443/a/../b",
			"TS_HOSTNAME": "", "TS_AUTH_KEY": "", "TS_TAGS": "tag:ignored",
			"TS_EPHEMERAL": "true",
		]
		let configuration = NodeConfiguration(environment: environment)
		#expect(configuration.controlURL == "https://example.com/b")
		#expect(configuration.hostname == "")
		#expect(configuration.tags.isEmpty)
		#expect(!configuration.ephemeral)
		#expect(NodeConfiguration.authKey(environment: environment) == "")
		#expect(NodeConfiguration.authKey(environment: [:]) == nil)
		#expect(!String(reflecting: configuration).contains("TS_AUTH_KEY"))
	}

	@Test(
		"An invalid environment URL fails node creation instead of falling back to the public control plane",
		arguments: ["relative", "https://host:65536/", "https://[invalid"]
	)
	func invalidURL(_ url: String) throws {
		let configuration = NodeConfiguration(environment: ["TS_CONTROL_URL": url])
		#expect(configuration.controlURL != NodeConfiguration().controlURL)
		#expect(throws: NodeError.invalidConfiguration) {
			try TailscaleNode(configuration: configuration)
		}
		#expect(throws: NodeError.invalidConfiguration) {
			try TailscaleNode(configuration: NodeConfiguration(controlURL: url))
		}
	}

	@Test("An empty environment URL keeps the default endpoint")
	func emptyURL() {
		#expect(NodeConfiguration(environment: ["TS_CONTROL_URL": ""]).controlURL == NodeConfiguration().controlURL)
	}

	@Test("A syntactically valid environment URL still needs a supported network endpoint")
	func unsupportedScheme() {
		let configuration = NodeConfiguration(environment: ["TS_CONTROL_URL": "mailto:somebody@example.com"])
		#expect(configuration.controlURL == "mailto:somebody@example.com")
		#expect(throws: NodeError.invalidConfiguration) {
			try TailscaleNode(configuration: configuration)
		}
	}

	@Test("Proxies come from the environment the configuration reads, and never print credentials")
	func proxies() {
		let environment = [
			"HTTPS_PROXY": "http://user:secret@proxy.example:3128", "ALL_PROXY": "socks5://u:hidden@[2001:db8::1]",
		]
		let configuration = NodeConfiguration(environment: environment)
		#expect(configuration.proxies == NodeConfiguration.Proxies(environment: environment))
		#expect(!configuration.proxies.isEmpty)
		#expect(NodeConfiguration(environment: [:]).proxies == .none)
		#expect(NodeConfiguration(proxies: .none).proxies.isEmpty)
		#expect(
			configuration.proxies.description
				== "Proxies(https: http://proxy.example:3128, all: socks5://[2001:db8::1]:1080)"
		)
		for text in [String(reflecting: configuration), String(describing: configuration), "\(configuration.proxies)"] {
			#expect(!text.contains("secret") && !text.contains("hidden") && !text.contains("user"))
		}
		// x/net accepts only SOCKS5 in ALL_PROXY.
		#expect(NodeConfiguration.Proxies(environment: ["ALL_PROXY": "http://proxy.example"]) == .none)
	}
}
