// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// DERP map fetches through a CONNECT proxy: the fetch's 10 s bound covers a
// proxy that never answers, and an https URL's host is the TLS identity even
// when it is an IP literal, as Go's net/http verifies it.

import ControlNative
import NIOCore
import NIOSSL
import TailscaleTestSupport
import Testing

@testable import Tailcat

private let mapJSON = """
	{"Regions":{"1":{"RegionID":1,"RegionCode":"nyc","Nodes":[{"Name":"1a","RegionID":1,"HostName":"derp1a.example"}]}}}
	"""

@Suite("tailcat DERP map through a proxy", .timeLimit(.minutes(1)))
struct DERPMapProxyTests {
	private static func proxies(_ port: Int) -> ProxyConfiguration {
		ProxyConfiguration(environment: ["HTTPS_PROXY": "http://127.0.0.1:\(port)"])
	}

	private static var trustRoots: NIOSSLTrustRoots {
		get throws {
			try .certificates([NIOSSLCertificate(bytes: Array(IPTLSFixtures.ca.utf8), format: .pem)])
		}
	}

	private static func serverContext() throws -> NIOSSLContext {
		let configuration = TLSConfiguration.makeServerConfiguration(
			certificateChain: [
				.certificate(try NIOSSLCertificate(bytes: Array(IPTLSFixtures.certificate.utf8), format: .pem))
			],
			privateKey: .privateKey(try NIOSSLPrivateKey(bytes: Array(IPTLSFixtures.privateKey.utf8), format: .pem))
		)
		return try NIOSSLContext(configuration: configuration)
	}

	@Test("A proxy that accepts and never answers fails the fetch at its deadline and loses its connection")
	func silentProxy() async throws {
		let proxy = try await LocalConnectProxy(tls: nil)
		let fetcher = DERPMapFetcher(timeout: .milliseconds(500))
		let clock = ContinuousClock()
		let started = clock.now
		await #expect(throws: TailcatError.derpMapUnavailable) {
			try await fetcher.regions(
				at: "https://map.example/derpmap",
				mode: .client,
				trustRoots: try Self.trustRoots,
				proxies: Self.proxies(proxy.port)
			)
		}
		#expect(started.duration(to: clock.now) < .seconds(10))
		#expect(proxy.log.accepted == 1)
		var turns = 0
		while proxy.log.closed < 1, turns < 200 {
			turns += 1
			try await clock.sleep(for: .milliseconds(10))
		}
		#expect(proxy.log.closed == 1)
		try await proxy.close()
	}

	@Test(
		"An https URL's name or IP literal is its certificate identity inside the tunnel",
		arguments: [
			("https://map.example/derpmap", "map.example:443"),
			("https://192.0.2.10/derpmap", "192.0.2.10:443"),
			("https://[2001:db8::10]:8443/derpmap", "[2001:db8::10]:8443"),
		]
	)
	func identity(url: String, connect: String) async throws {
		let proxy = try await LocalConnectProxy(tls: try Self.serverContext(), body: Array(mapJSON.utf8))
		let regions = try await DERPMapFetcher(timeout: .seconds(30)).regions(
			at: url,
			mode: .client,
			trustRoots: try Self.trustRoots,
			proxies: Self.proxies(proxy.port)
		)
		#expect(regions.keys.sorted() == [1])
		#expect(proxy.log.targets == [connect])
		try await proxy.close()
	}

	@Test(
		"A certificate without the URL's name or IP fails the fetch",
		arguments: ["https://other.example/derpmap", "https://192.0.2.11/derpmap", "https://[2001:db8::11]/derpmap"]
	)
	func mismatch(url: String) async throws {
		let proxy = try await LocalConnectProxy(tls: try Self.serverContext(), body: Array(mapJSON.utf8))
		await #expect(throws: TailcatError.derpMapUnavailable) {
			try await DERPMapFetcher(timeout: .seconds(30)).regions(
				at: url,
				mode: .client,
				trustRoots: try Self.trustRoots,
				proxies: Self.proxies(proxy.port)
			)
		}
		#expect(proxy.log.targets.count == 1)
		try await proxy.close()
	}
}
