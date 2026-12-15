// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Foundation
#if canImport(FoundationNetworking)
	import FoundationNetworking
#endif
#if canImport(Network)
	import Network
#endif
import NIOCore
@_spi(AdapterSupport) import TailscaleProxy
import TailscaleURLSession
import Testing

@Suite("URLSession tailnet configuration")
struct ConfigurationTests {
	/// Endpoints come only from a bound loopback listener; nothing else can
	/// reach `useTailscaleProxy` and receive the proxy's credentials.
	@Test(arguments: ["0.0.0.0", "100.64.0.1", "::", "fd7a:115c:a1e0::1"])
	func nonLoopbackListener(host: String) throws(any Error) {
		let proxy = LocalProxy(protocol: .httpConnect)
		#expect(try ProxyEndpoint(proxy: proxy, at: SocketAddress(ipAddress: host, port: 1234)) == nil)
	}

	@Test(arguments: ["", "http://example", "host:80", "space name", "host/path", "host\n"])
	func invalidDomain(domain: String) throws(any Error) {
		let configuration = URLSessionConfiguration.ephemeral
		let endpoint = try Self.endpoint(LocalProxy(protocol: .httpConnect), host: "127.0.0.1")
		#expect(throws: URLSessionProxyError.invalidMatchDomain) {
			try configuration.useTailscaleProxy(endpoint, matchingDomains: [domain])
		}
	}

	@Test
	func unboundListener() throws(any Error) {
		let proxy = LocalProxy(protocol: .httpConnect)
		for address in try [
			SocketAddress(ipAddress: "127.0.0.1", port: 0),
			SocketAddress(unixDomainSocketPath: "/tmp/urlsession-test"),
		] {
			#expect(ProxyEndpoint(proxy: proxy, at: address) == nil)
		}
	}

	#if canImport(Network)
		@Test
		func backgroundSession() throws(any Error) {
			let configuration = URLSessionConfiguration.background(withIdentifier: "tailscale-configuration-test")
			let endpoint = try Self.endpoint(LocalProxy(protocol: .httpConnect), host: "127.0.0.1")
			#expect(throws: URLSessionProxyError.backgroundSessionUnsupported) {
				try configuration.useTailscaleProxy(endpoint)
			}
			#expect(configuration.proxyConfigurations.isEmpty)
		}
	#endif

	@Test(arguments: ProxyProtocol.allCases, ["127.0.0.1", "::1"])
	func platform(
		protocolKind: ProxyProtocol,
		host: String
	) throws(any Error) {
		let configuration = URLSessionConfiguration.ephemeral
		configuration.timeoutIntervalForRequest = 19
		configuration.httpAdditionalHeaders = ["X-Application": "retained"]
		let endpoint = try Self.endpoint(LocalProxy(protocol: protocolKind), host: host)
		#if canImport(Network)
			try configuration.useTailscaleProxy(endpoint, matchingDomains: ["example.ts.net"])
			#expect(configuration.proxyConfigurations.count == 1)
			#expect(!configuration.proxyConfigurations[0].allowFailover)
			#expect(configuration.proxyConfigurations[0].matchDomains == ["example.ts.net"])
		#else
			#expect(throws: URLSessionProxyError.platformUnsupported) {
				try configuration.useTailscaleProxy(endpoint)
			}
		#endif
		#expect(configuration.timeoutIntervalForRequest == 19)
		#expect(configuration.httpAdditionalHeaders?["X-Application"] as? String == "retained")
	}

	/// A rejected call leaves a preconfigured session unchanged; an accepted
	/// one replaces its proxy entries and keeps everything else.
	@Test
	func preconfiguredSession() throws(any Error) {
		let configuration = URLSessionConfiguration.ephemeral
		configuration.timeoutIntervalForRequest = 23
		#if canImport(Network)
			var existing = ProxyConfiguration(httpCONNECTProxy: .hostPort(host: "192.0.2.1", port: 8080))
			existing.matchDomains = ["existing.example"]
			configuration.proxyConfigurations = [existing]
		#endif
		let endpoint = try Self.endpoint(LocalProxy(protocol: .httpConnect), host: "127.0.0.1")
		#expect(throws: URLSessionProxyError.invalidMatchDomain) {
			try configuration.useTailscaleProxy(endpoint, matchingDomains: ["example.ts.net", "host:80"])
		}
		#expect(configuration.timeoutIntervalForRequest == 23)
		#if canImport(Network)
			#expect(configuration.proxyConfigurations.map(\.matchDomains) == [["existing.example"]])
			try configuration.useTailscaleProxy(endpoint)
			#expect(configuration.proxyConfigurations.map(\.matchDomains) == [[]])
			#expect(configuration.proxyConfigurations.map(\.allowFailover) == [false])
		#else
			#expect(throws: URLSessionProxyError.platformUnsupported) { try configuration.useTailscaleProxy(endpoint) }
		#endif
		#expect(configuration.timeoutIntervalForRequest == 23)
	}

	private static func endpoint(_ proxy: LocalProxy, host: String) throws(any Error) -> ProxyEndpoint {
		try #require(try ProxyEndpoint(proxy: proxy, at: SocketAddress(ipAddress: host, port: 1234)))
	}
}
