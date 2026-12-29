// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Keys
import Testing

// Reference: ts_control/src/{config,client/register}.rs at b44db0da2dc2cc4becd58d1337e81267cf426e17.
@testable import Control

@Suite("Control registration reference behavior")
struct RegistrationTests {
	@Test("Registration fields preserve keys, hostname, auth, followup and non-ephemeral default")
	func fields() throws {
		let node = NodePrivateKey()
		let lock = NetworkLockPrivateKey()
		let config = RegistrationConfiguration(hostname: "swift-node", clientName: "test")
		let request = ControlRegistration.request(
			configuration: config,
			nodeKey: node.publicKey,
			networkLockKey: lock.publicKey,
			authKey: "test-only-secret",
			followup: "https://example.com/auth"
		)
		let encoded = try ControlJSON.encode(request)
		let decoded = try ControlJSON.decode(RegisterRequest.self, from: encoded.span)
		#expect(decoded.version == .current)
		#expect(decoded.nodeKey == node.publicKey)
		#expect(decoded.nlKey == lock.publicKey)
		#expect(decoded.hostinfo.hostname == "swift-node")
		#expect(decoded.hostinfo.app == "swift-tailscale (test)")
		#expect(decoded.auth?.authKey == "test-only-secret")
		#expect(decoded.followup == "https://example.com/auth")
		#expect(!decoded.ephemeral)
		#expect(!String(decoding: encoded, as: UTF8.self).contains("Ephemeral"))
	}

	@Test("Requested tags are sent as Go does (CR6); explicit ephemeral true is retained")
	func configuration() throws {
		var config = RegistrationConfiguration()
		config.tags = ["tag:server", "tag:prod"]
		config.ephemeral = true
		let node = NodePrivateKey()
		let lock = NetworkLockPrivateKey()
		let request = ControlRegistration.request(
			configuration: config,
			nodeKey: node.publicKey,
			networkLockKey: lock.publicKey
		)
		#expect(request.ephemeral)
		#expect(request.hostinfo.requestTags == ["tag:server", "tag:prod"])
		let encoded = try String(decoding: ControlJSON.encode(request), as: UTF8.self)
		#expect(encoded.contains(#""RequestTags":["tag:server","tag:prod"]"#))
		config.tags = []
		let untagged = ControlRegistration.request(
			configuration: config,
			nodeKey: node.publicKey,
			networkLockKey: lock.publicKey
		)
		#expect(untagged.hostinfo.requestTags == nil)
		#expect(request.auth == nil)
		#expect(request.followup == nil)
		#expect(request.hostinfo.hostname.isEmpty)
	}

	@Test("Custom control URL preserves authority; key, registration and map keep the base path, as Go")
	func endpoint() throws {
		let endpoint = try ControlEndpoint("https://example.com:8443/prefix/")
		#expect(endpoint.host == "example.com")
		#expect(endpoint.port == 8443)
		#expect(endpoint.authority == "example.com:8443")
		#expect(endpoint.registrationPath == "/prefix/machine/register")
		// Go appends to serverURL; Rust's relative resolution dropped this base.
		let bare = try ControlEndpoint("https://example.com/prefix")
		#expect(bare.registrationPath == "/prefix/machine/register")
		#expect(bare.mapPath == "/prefix/machine/map")
		#expect(bare.keyPath == "/prefix/key")
		#expect(try ControlEndpoint("https://example.com").registrationPath == "/machine/register")
		#expect(endpoint.keyPath == "/prefix/key")
		let defaultHTTP = try ControlEndpoint("http://example.com:80/")
		#expect(defaultHTTP.authority == "example.com")
		// The key is fetched like the configured URL, as in Go: plain HTTP on port 80.
		#expect(defaultHTTP.port == 80 && !defaultHTTP.usesTLS)
		#expect(defaultHTTP.keyPath == "/key")
		#expect(try ControlEndpoint("https://example.com:443/").authority == "example.com")
		let ipv6 = try ControlEndpoint("http://[::1]:8080/")
		#expect(ipv6.host == "::1")
		#expect(ipv6.authority == "[::1]:8080")
		#expect(!ipv6.usesTLS)
		#expect(ipv6.keyPath == "/key")
		for text in [
			"file:///tmp/control", "https:///", "https://example.com:0", "https://example.com:65536",
		] {
			#expect(throws: RegistrationError.invalidURL) { try ControlEndpoint(text) }
		}
	}

	@Test("Authorized, awaiting approval, interactive, expired and rejected responses remain distinct")
	func responses() throws {
		#expect(
			try ControlRegistration.validate(
				response: RegisterResponse.decodeFixture(#"{"MachineAuthorized":true}"#)
			)
		)
		// Go: no error and no URL is success; approval is read later from the netmap.
		#expect(try !ControlRegistration.validate(response: RegisterResponse()))
		#expect(throws: RegistrationError.machineNotAuthorized(authURL: "https://example.com/auth")) {
			try ControlRegistration.validate(
				response: RegisterResponse.decodeFixture(#"{"AuthURL":"https://example.com/auth"}"#)
			)
		}
		// Server error text wins over every other field, as in Go's doLogin.
		#expect(throws: RegistrationError.machineNotAuthorized(authURL: nil)) {
			try ControlRegistration.validate(
				response: RegisterResponse.decodeFixture(
					#"{"Error":"invalid key","AuthURL":"https://example.com/auth","NodeKeyExpired":true}"#
				)
			)
		}
		// Go's doLogin returns a logout's error text to the user as is.
		try ControlRegistration.validateLogout(response: RegisterResponse())
		#expect(throws: RegistrationError.rejected("node is locked")) {
			try ControlRegistration.validateLogout(
				response: RegisterResponse.decodeFixture(#"{"Error":"node is locked"}"#)
			)
		}
		// A returned signature asks for a new key even without the expiry flag.
		#expect(throws: RegistrationError.nodeKeyExpired(signature: [1, 2, 3])) {
			try ControlRegistration.validate(
				response: RegisterResponse.decodeFixture(#"{"NodeKeySignature":"AQID","MachineAuthorized":true}"#)
			)
		}
		#expect(throws: RegistrationError.nodeKeyExpired(signature: nil)) {
			try ControlRegistration.validate(
				response: RegisterResponse.decodeFixture(#"{"NodeKeyExpired":true,"MachineAuthorized":true}"#)
			)
		}
		#expect(throws: RegistrationError.invalidResponse) {
			try ControlRegistration.validate(
				response: RegisterResponse.decodeFixture(#"{"AuthURL":"not a URL"}"#)
			)
		}
	}

	@Test("Go early challenge JSON validates its key while tolerating unknown fields")
	func challengeJSON() throws {
		let key = "chalpub:" + String(repeating: "01", count: 32)
		for text in [
			"null", "{}", #"{"nodeKeyChallenge":null}"#,
			"{\"nodeKeyChallenge\":\"\(key)\",\"future\":true}",
		] {
			try ControlEarlyNoise.validate(Array(text.utf8).span)
		}
		for text in ["", "[]", "{", #"{"nodeKeyChallenge":"test"}"#, #"{"nodeKeyChallenge":123}"#] {
			#expect(throws: RegistrationError.invalidChallenge) {
				try ControlEarlyNoise.validate(Array(text.utf8).span)
			}
		}
	}
}
