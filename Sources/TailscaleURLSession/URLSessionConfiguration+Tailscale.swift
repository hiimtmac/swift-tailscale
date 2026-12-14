// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

@_spi(AdapterSupport) public import TailscaleProxy
#if canImport(FoundationNetworking)
	public import FoundationNetworking
#else
	public import Foundation
#endif
#if canImport(Network)
	import Network
#endif

extension URLSessionConfiguration {
	/// Route matching HTTP/HTTPS requests through the proxy at `proxy`, from
	/// `LocalProxy.endpoint`. An empty domain list uses the native API's
	/// all-destinations behavior. Explicit domains opt into split routing;
	/// unmatched destinations use the session's ordinary networking. Keep the
	/// proxy running for the session's lifetime. This replaces any existing
	/// `proxyConfigurations` entries. Linux FoundationNetworking
	/// lacks the required per-session proxy API and throws `platformUnsupported`
	/// without changing this configuration.
	public func useTailscaleProxy(
		_ proxy: ProxyEndpoint,
		matchingDomains: [String] = []
	) throws(URLSessionProxyError) {
		guard
			matchingDomains.allSatisfy({ domain in
				!domain.isEmpty && domain.utf8.count <= 253
					// Excludes '/', ':', '@', '?', '#' and '\'.
					&& domain.utf8.allSatisfy { $0 > 32 && $0 < 127 && ![47, 58, 64, 63, 35, 92].contains($0) }
			})
		else { throw .invalidMatchDomain }
		guard identifier == nil else { throw .backgroundSessionUnsupported }
		#if canImport(Network)
			// A ProxyEndpoint comes only from a bound listener: its port is 1...65535.
			guard let endpointPort = NWEndpoint.Port(rawValue: UInt16(proxy.port)) else {
				preconditionFailure("ProxyEndpoint port out of range")
			}
			let endpoint = NWEndpoint.hostPort(host: NWEndpoint.Host(proxy.host), port: endpointPort)
			var configuration: ProxyConfiguration
			switch proxy.protocolKind {
			case .httpConnect: configuration = ProxyConfiguration(httpCONNECTProxy: endpoint)
			case .socks5: configuration = ProxyConfiguration(socksv5Proxy: endpoint)
			}
			configuration.applyCredential(username: proxy.credentials.username, password: proxy.credentials.password)
			configuration.allowFailover = false
			configuration.matchDomains = matchingDomains
			proxyConfigurations = [configuration]
		#else
			throw .platformUnsupported
		#endif
	}
}
