// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

@testable import ControlNative
import Keys
// Behavioral cases derived from tailscale-rs/src/config.rs at b44db0da.
// That file has no upstream unit tests.
import PlatformFoundation
import Testing

@testable import Control

@Suite("tailscale::config behavioral coverage")
struct ConfigurationTests {
	@Test("Config::default and conversion to ts_control::Config")
	func defaults() {
		let config = NodeConfiguration()
		#expect(config.registration.controlURL == "https://controlplane.tailscale.com/")
		#expect(config.registration.hostname == nil)
		#expect(config.registration.clientName == nil)
		#expect(config.registration.tags.isEmpty)
		#expect(!config.registration.ephemeral)
		let node = NodeState(persisted: config.keyState)
		#expect(node.nodeKeys.publicKey == config.keyState.nodeKey.importKey().publicKey)
	}

	@Test("Explicit configuration reaches registration without serializing credentials")
	func explicitConfiguration() {
		let config = NodeConfiguration(
			controlURL: "https://control.example/prefix/",
			hostname: "test-node",
			clientName: "test-app",
			tags: ["tag:test"],
			ephemeral: true
		)
		let node = NodeState(persisted: config.keyState)
		let request = ControlRegistration.request(
			configuration: config.registration,
			nodeKey: node.nodeKeys.publicKey,
			networkLockKey: node.networkLockKeys.publicKey,
			authKey: "test-auth",
			nodeKeySignature: [1, 2, 3]
		)
		#expect(request.nodeKeySignature == JSONBytes([1, 2, 3]))
		#expect(config.registration.controlURL == "https://control.example/prefix/")
		#expect(config.registration.tags == ["tag:test"])
		#expect(request.hostinfo.hostname == "test-node")
		#expect(request.hostinfo.app == "swift-tailscale (test-app)")
		#expect(request.ephemeral)
		#expect(config.debugDescription == "NodeConfiguration([redacted])")
	}

	@Test("Config::default_from_env keeps missing defaults and preserves empty hostname")
	func environment() {
		let empty = NodeConfiguration(environment: [:])
		#expect(empty.registration.hostname == nil)
		#expect(empty.registration.controlURL == "https://controlplane.tailscale.com/")
		let configured = NodeConfiguration(environment: [
			"TS_CONTROL_URL": "https://control.example:8443/prefix/", "TS_HOSTNAME": "",
			"TS_AUTH_KEY": "synthetic-auth", "TS_EPHEMERAL": "true", "TS_TAGS": "tag:ignored",
		])
		#expect(configured.registration.controlURL == "https://control.example:8443/prefix/")
		#expect(configured.registration.hostname == "")
		#expect(!configured.registration.ephemeral)
		#expect(configured.registration.tags.isEmpty)
		#expect(configured.registration.clientName == nil)
	}

	@Test(
		"Invalid TS_CONTROL_URL is kept so registration fails instead of using the public control plane",
		arguments: [
			"relative/path", ":bad", "https://[invalid", "https://host:invalid/", "http://", "https://host:65536/",
		]
	)
	func invalidURL(_ input: String) {
		let config = NodeConfiguration(environment: ["TS_CONTROL_URL": input, "TS_HOSTNAME": "node"])
		#expect(config.registration.controlURL == input)
		#expect(throws: RegistrationError.invalidURL) { try ControlEndpoint(config.registration.controlURL) }
		#expect(config.registration.hostname == "node")
		let empty = NodeConfiguration(environment: ["TS_CONTROL_URL": ""])
		#expect(empty.registration.controlURL == "https://controlplane.tailscale.com/")
	}

	@Test(
		"TS_CONTROL_URL normalization matches the pinned url crate",
		arguments: [
			["https://control.example", "https://control.example/"],
			["HTTPS://EXAMPLE.COM:443/a/../b", "https://example.com/b"],
			["https:example.com", "https://example.com/"],
			["  https://example.com  ", "https://example.com/"],
			["mailto:someone@example.com", "mailto:someone@example.com"],
			["http://127.0.0.1:8080/prefix/", "http://127.0.0.1:8080/prefix/"],
			["https://[::1]:443/", "https://[::1]/"],
		]
	)
	func normalizedURL(_ pair: [String]) {
		let config = NodeConfiguration(environment: ["TS_CONTROL_URL": pair[0]])
		#expect(config.registration.controlURL == pair[1])
	}

	@Test("auth_key_from_env is separate and preserves absent, empty and present values")
	func authKey() {
		#expect(NodeConfiguration.authKey(environment: [:]) == nil)
		#expect(NodeConfiguration.authKey(environment: ["TS_AUTH_KEY": ""]) == "")
		#expect(NodeConfiguration.authKey(environment: ["TS_AUTH_KEY": "synthetic"]) == "synthetic")
		let environment = ProcessInfo.processInfo.environment
		let expected = environment["TS_AUTHKEY"].flatMap { $0.isEmpty ? nil : $0 } ?? environment["TS_AUTH_KEY"]
		#expect(NodeConfiguration.authKey() == expected)
	}

	@Test("AK1: a nonempty TS_AUTHKEY wins over TS_AUTH_KEY, as in Go tsnet")
	func authKeyGoOrder() {
		#expect(NodeConfiguration.authKey(environment: ["TS_AUTHKEY": "go"]) == "go")
		#expect(NodeConfiguration.authKey(environment: ["TS_AUTHKEY": "go", "TS_AUTH_KEY": "rust"]) == "go")
		#expect(NodeConfiguration.authKey(environment: ["TS_AUTHKEY": "", "TS_AUTH_KEY": "rust"]) == "rust")
		#expect(NodeConfiguration.authKey(environment: ["TS_AUTHKEY": ""]) == nil)
	}
}
