// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import BART
import Control
import Keys
@_spi(BrowserSupport) @testable import TailscaleBrowserSupport
import Testing

@Suite("Browser peer and relay policy")
struct BrowserDirectoryTests {
	@Test("Reconnects back off exponentially with clamped jitter and never give up")
	func reconnectBackoff() {
		var backoff = BrowserReconnectBackoff()
		#expect(backoff.delay(afterUptime: .zero, jitter: 1) == .zero)
		let expected: [Duration] = [
			.milliseconds(250), .milliseconds(500), .seconds(1), .seconds(2), .seconds(4), .seconds(8),
			.seconds(16), .seconds(30), .seconds(30),
		]
		for delay in expected {
			#expect(close(backoff.delay(afterUptime: .seconds(1), jitter: 1), delay))
		}
		for _ in 0..<100 { _ = backoff.delay(afterUptime: .zero, jitter: 1) }
		#expect(close(backoff.delay(afterUptime: .zero, jitter: 1), .seconds(30)))
		#expect(backoff.delay(afterUptime: .zero, jitter: 5) <= .seconds(30))
		// A connection that stayed up resets the sequence to an immediate retry.
		#expect(backoff.delay(afterUptime: BrowserReconnectBackoff.healthyUptime, jitter: 1) == .zero)
		#expect(close(backoff.delay(afterUptime: .zero, jitter: 0), .milliseconds(200)))
		#expect(close(backoff.delay(afterUptime: .zero, jitter: 2), .milliseconds(600)))
		#expect(backoff.consecutiveFailures == 3)
	}

	private func close(_ lhs: Duration, _ rhs: Duration) -> Bool {
		lhs - rhs < .microseconds(1) && rhs - lhs < .microseconds(1)
	}

	@Test("Browser registration sends Ephemeral only when requested")
	func ephemeralRegistration() throws {
		let node = NodePrivateKey()
		let lock = NetworkLockPrivateKey()
		for configuration in [BrowserConfiguration(), BrowserConfiguration(ephemeral: true)] {
			let request = ControlRegistration.request(
				configuration: configuration.registration,
				nodeKey: node.publicKey,
				networkLockKey: lock.publicKey
			)
			let encoded = try ControlJSON.encode(request)
			let json = String(decoding: encoded, as: UTF8.self)
			#expect(json.contains(#""Ephemeral":true"#) == configuration.ephemeral)
			#expect(json.contains(#""Ephemeral""#) == configuration.ephemeral)
			#expect(request.auth == nil)
		}
		#expect(!BrowserConfiguration().ephemeral)
		#expect(BrowserConfiguration(ephemeral: true).ephemeral)
	}

	@Test("Browser enrollment exposes only a permitted login link")
	func loginLinks() throws {
		let hosted = try #require(BrowserControlServer(BrowserConfiguration.hostedControlURL))
		let url = "https://login.tailscale.com/a/test"
		#expect(hosted.loginError(url) == .needsLogin(url: url))
		#expect(hosted.loginError("https://other.example/join") == .authenticationRejected)
		let defaultPort = try #require(BrowserControlServer("https://CONTROLPLANE.TAILSCALE.COM:443"))
		#expect(defaultPort.loginError("https://other.example/join") == .authenticationRejected)
		#expect(hosted.loginError("http://login.tailscale.com/join") == .authenticationRejected)
		let local = try #require(BrowserControlServer("http://127.0.0.1:8080"))
		let localURL = "http://127.0.0.1:8080/register"
		#expect(local.loginError(localURL) == .needsLogin(url: localURL))
		#expect(local.loginError("file:///example") == .authenticationRejected)
	}

	@Test("Control URLs derive key, socket and authority, and reject unsafe forms")
	func controlServer() throws {
		let hosted = try #require(BrowserControlServer(BrowserConfiguration.hostedControlURL))
		#expect(hosted.keyURL == "https://controlplane.tailscale.com/key?v=152")
		#expect(hosted.socketURL == "wss://controlplane.tailscale.com/ts2021")
		#expect(hosted.authority == "controlplane.tailscale.com")
		let prefixed = try #require(BrowserControlServer("https://Headscale.Example.com:8443/ts/"))
		#expect(prefixed.keyURL == "https://headscale.example.com:8443/ts/key?v=152")
		#expect(prefixed.socketURL == "wss://headscale.example.com:8443/ts/ts2021")
		#expect(prefixed.authority == "headscale.example.com:8443")
		let loopback = try #require(BrowserControlServer("http://127.0.0.1:8080"))
		#expect(loopback.socketURL == "ws://127.0.0.1:8080/ts2021")
		#expect(BrowserControlServer("http://[::1]:8080")?.keyURL == "http://[::1]:8080/key?v=152")
		for invalid in [
			"", "controlplane.tailscale.com", "ftp://control.test", "http://control.test", "https://",
			"https://user@control.test", "https://control.test?x=1", "https://control.test/#a",
			"https://control.test:0", "https://control.test:65536", "https://control.test:08",
			"https://control.test/a//b", "https://control.test/../x", "https://[::2]", "https://bad_host",
			"https://control.test/a b",
		] {
			#expect(BrowserControlServer(invalid) == nil, "\(invalid)")
		}
		#expect(BrowserConfiguration().identityScope == "controlplane.tailscale.com:default")
		#expect(
			BrowserConfiguration(controlURL: "https://h.test/p", identityName: "work").identityScope == "h.test/p:work"
		)
	}

	private func node(
		_ id: Int64,
		_ name: String,
		_ addresses: [String],
		region: Int = 2
	) throws -> Control::Node {
		var value = Control::Node()
		value.id = id
		value.stableId = String(id)
		value.key = NodePublicKey(bytes: InlineArray(repeating: UInt8(id)))
		value.name = name
		value.homeDerp = region
		value.addresses = try addresses.map { try IPPrefixText($0) }
		return value
	}

	@Test("All authoritative peers resolve; IPv6 and exact IPs need no host DNS")
	func peersAndFamilies() throws {
		let local = try node(1, "browser.test", ["100.64.0.1/32", "fd7a:115c:a1e0::1/128"])
		let first = try node(2, "one.test.", ["100.64.0.2/32", "fd7a:115c:a1e0::2/128"])
		let second = try node(3, "two.test", ["fd7a:115c:a1e0::3/128"])
		let directory = BrowserPeerDirectory(snapshot: NetmapSnapshot(node: local, peers: [2: first, 3: second]))
		#expect(try directory.destination("ONE.TEST", family: .ipv4).peer.id == 2)
		#expect(try directory.destination("one.test", family: .ipv6).remote.text == "fd7a:115c:a1e0::2")
		#expect(try directory.destination("fd7a:115c:a1e0::3", family: .automatic).peer.id == 3)
		#expect(throws: BrowserClientError.peerUnavailable) {
			try directory.destination("unknown.test", family: .automatic)
		}
		#expect(throws: BrowserClientError.peerUnavailable) { try directory.destination("two.test", family: .ipv4) }
	}

	@Test("Ambiguous names and revoked peers cannot select an arbitrary identity")
	func ambiguousAndRevoked() throws {
		let local = try node(1, "browser.test", ["100.64.0.1/32"])
		let first = try node(2, "same.test", ["100.64.0.2/32"])
		var second = try node(3, "same.test", ["100.64.0.3/32"])
		var directory = BrowserPeerDirectory(snapshot: NetmapSnapshot(node: local, peers: [2: first, 3: second]))
		#expect(throws: BrowserClientError.peerUnavailable) {
			try directory.destination("same.test", family: .automatic)
		}
		second.expired = true
		directory = BrowserPeerDirectory(snapshot: NetmapSnapshot(node: local, peers: [3: second]))
		#expect(throws: BrowserClientError.peerUnavailable) {
			try directory.destination("100.64.0.3", family: .automatic)
		}
	}

	@Test("A host matches peers by name or address, and each peer counts once")
	func nameAndAddressMatches() throws {
		let local = try node(1, "browser.test", ["100.64.0.1/32"])
		let named = try node(2, "100.64.0.2", ["100.64.0.2/32"])
		let directory = BrowserPeerDirectory(snapshot: NetmapSnapshot(node: local, peers: [2: named]))
		#expect(try directory.destination("100.64.0.2", family: .automatic).peer.id == 2)
		// Another peer's name equal to the literal makes the host ambiguous.
		let address = try node(2, "two.test", ["100.64.0.2/32"])
		let impostor = try node(3, "100.64.0.2.", ["100.64.0.3/32"])
		let ambiguous = BrowserPeerDirectory(snapshot: NetmapSnapshot(node: local, peers: [2: address, 3: impostor]))
		#expect(throws: BrowserClientError.peerUnavailable) {
			try ambiguous.destination("100.64.0.2", family: .automatic)
		}
		#expect(try ambiguous.destination("TWO.test.", family: .automatic).peer.id == 2)
	}

	@Test("Relay metadata changes preserve stream identity; key/address removal invalidates it")
	func updates() throws {
		let local = try node(1, "browser.test", ["100.64.0.1/32"])
		var peer = try node(2, "one.test", ["100.64.0.2/32"])
		var directory = BrowserPeerDirectory(snapshot: NetmapSnapshot(node: local, peers: [2: peer]))
		let destination = try directory.destination("one.test", family: .automatic)
		peer.homeDerp = 9
		directory = BrowserPeerDirectory(snapshot: NetmapSnapshot(node: local, peers: [2: peer]))
		#expect(directory.contains(destination))
		peer.key = NodePublicKey(bytes: InlineArray(repeating: 99))
		directory = BrowserPeerDirectory(snapshot: NetmapSnapshot(node: local, peers: [2: peer]))
		#expect(!directory.contains(destination))
		directory = BrowserPeerDirectory(snapshot: NetmapSnapshot(node: local))
		#expect(!directory.contains(destination))
	}

	@Test("Home candidates exclude prohibited regions and unverified or STUN-only servers")
	func relayCandidates() {
		var valid = DerpServer()
		valid.hostname = "relay.example.test"
		var region = DerpRegion()
		region.id = 9
		region.nodes = [valid]
		var prohibited = region
		prohibited.id = 1
		prohibited.noMeasureNoHome = true
		var insecure = valid
		insecure.insecureForTests = true
		var unusable = region
		unusable.id = 2
		unusable.nodes = [insecure]
		var map = DerpMap()
		map.regions = [1: prohibited, 2: unusable, 9: region]
		#expect(BrowserRelayPolicy.homeCandidates(map, preferred: nil) == [9])
		#expect(BrowserRelayPolicy.urls(prohibited) == ["wss://relay.example.test/derp"])
		#expect(BrowserRelayPolicy.urls(unusable).isEmpty)
	}

	@Test("An overlapping route cannot silently redirect a named or existing connection")
	func routeOwnership() throws {
		let local = try node(1, "browser.test", ["100.64.0.1/32"])
		let first = try node(2, "one.test", ["100.64.0.2/32"])
		var second = try node(3, "two.test", ["100.64.0.3/32"])
		var directory = BrowserPeerDirectory(snapshot: NetmapSnapshot(node: local, peers: [2: first, 3: second]))
		let destination = try directory.destination("one.test", family: .automatic)
		second.allowedIps = try [IPPrefixText("100.64.0.2/32"), IPPrefixText("100.64.0.3/32")]
		directory = BrowserPeerDirectory(snapshot: NetmapSnapshot(node: local, peers: [2: first, 3: second]))
		#expect(!directory.contains(destination))
		#expect(throws: BrowserClientError.peerUnavailable) {
			try directory.destination("one.test", family: .automatic)
		}
		#expect(try directory.destination("two.test", family: .automatic).peer.id == 3)
	}

	@Test("Literal addresses pin the requested family and canonical IPv6 value")
	func literalAddress() throws {
		let local = try node(1, "browser.test", ["100.64.0.1/32", "fd7a:115c:a1e0::1/128"])
		let peer = try node(2, "peer.test", ["100.64.0.2/32", "fd7a:115c:a1e0::2/128"])
		let directory = BrowserPeerDirectory(snapshot: NetmapSnapshot(node: local, peers: [2: peer]))
		let destination = try directory.destination("FD7A:115C:A1E0:0:0:0:0:2", family: .automatic)
		#expect(destination.remote.text == "fd7a:115c:a1e0::2")
		#expect(throws: BrowserClientError.peerUnavailable) {
			try directory.destination("fd7a:115c:a1e0::2", family: .ipv4)
		}
	}

	@Test("Peer resolution follows the dataplane's deterministic first key claimant")
	func duplicateKey() throws {
		let local = try node(1, "browser.test", ["100.64.0.1/32"])
		let first = try node(2, "one.test", ["100.64.0.2/32"])
		var duplicate = try node(3, "two.test", ["100.64.0.3/32"])
		duplicate.key = first.key
		let directory = BrowserPeerDirectory(snapshot: NetmapSnapshot(node: local, peers: [3: duplicate, 2: first]))
		#expect(try directory.destination("one.test", family: .automatic).peer.id == 2)
		#expect(throws: BrowserClientError.peerUnavailable) {
			try directory.destination("two.test", family: .automatic)
		}
		#expect(directory.peer(for: first.key)?.id == first.id)
		var inactive = first
		inactive.expired = true
		let expired = BrowserPeerDirectory(snapshot: NetmapSnapshot(peers: [2: inactive, 3: duplicate]))
		#expect(expired.peer(for: first.key)?.id == duplicate.id)
		inactive.expired = false
		inactive.isJailed = true
		let jailed = BrowserPeerDirectory(snapshot: NetmapSnapshot(peers: [2: inactive]))
		#expect(jailed.peer(for: first.key) == nil)
		let removed = BrowserPeerDirectory(snapshot: NetmapSnapshot())
		#expect(removed.peer(for: first.key) == nil)
	}

	@Test("Request headers need token names and single-line values; client-owned framing is rejected")
	func headerValidation() throws {
		try BrowserHTTPValidation.validate(headers: [
			.init(name: "Authorization", value: "Bearer abc.def"),
			.init(name: "Content-Type", value: "application/json; charset=utf-8"),
			.init(name: "X-Empty", value: ""),
			.init(name: "X-Tab", value: "a\tb"),
		])
		let rejected: [BrowserHTTPHeader] = [
			.init(name: "", value: "x"),
			.init(name: "Bad Name", value: "x"),
			.init(name: "Bad:Name", value: "x"),
			.init(name: "X-Split", value: "a\r\nInjected: yes"),
			.init(name: "X-Line", value: "a\nb"),
			.init(name: "X-Nul", value: "a\u{0}b"),
			.init(name: "X-Delete", value: "a\u{7F}b"),
			.init(name: "Host", value: "other.test"),
			.init(name: "content-length", value: "5"),
			.init(name: "Transfer-Encoding", value: "chunked"),
			.init(name: "Connection", value: "keep-alive"),
			.init(name: "Upgrade", value: "websocket"),
		]
		for header in rejected {
			#expect(throws: BrowserClientError.invalidRequest, "\(header)") {
				try BrowserHTTPValidation.validate(headers: [header])
			}
		}
		let many = Array(repeating: BrowserHTTPHeader(name: "X-A", value: "1"), count: 101)
		#expect(throws: BrowserClientError.invalidRequest) { try BrowserHTTPValidation.validate(headers: many) }
		let large = [BrowserHTTPHeader(name: "X-Large", value: String(repeating: "a", count: 16_384))]
		#expect(throws: BrowserClientError.invalidRequest) { try BrowserHTTPValidation.validate(headers: large) }
	}

	@Test("Invalid HTTP framing and resource settings are rejected before network activity")
	func validation() throws {
		for path in ["//other.test/", "/bad\r\nheader", "/bad#fragment", "/bad\\path", "relative"] {
			#expect(throws: BrowserClientError.invalidRequest) {
				try BrowserHTTPValidation.validate(hostname: "peer.test", path: path, bodyLength: 0)
			}
		}
		try BrowserHTTPValidation.validate(hostname: "peer.test", path: "/upload?q=1", bodyLength: nil)
		#expect(throws: BrowserClientError.invalidConfiguration) {
			try BrowserConfiguration(maximumConnections: 0).validate()
		}
		#expect(throws: BrowserClientError.invalidConfiguration) {
			try BrowserConfiguration(requestTimeout: .zero).validate()
		}
		#expect(throws: BrowserClientError.invalidConfiguration) {
			try BrowserConfiguration(maximumBufferedResponseBytes: Int.max).validate()
		}
		for configuration in [
			BrowserConfiguration(controlURL: "http://control.test"),
			BrowserConfiguration(trustRoots: []),
			BrowserConfiguration(trustRoots: ["not a certificate"]),
			BrowserConfiguration(identityName: ""),
			BrowserConfiguration(identityName: "a:b"),
			BrowserConfiguration(identityName: String(repeating: "a", count: 65)),
		] {
			#expect(throws: BrowserClientError.invalidConfiguration) { try configuration.validate() }
		}
		try BrowserConfiguration(controlURL: "https://h.test/p", identityName: "work-2.a_b").validate()
	}
}
