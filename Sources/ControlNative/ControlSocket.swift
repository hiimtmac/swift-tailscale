// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
import NIOCore
import NIOPosix
import NIOSSL

/// How an HTTP request on a control socket names its target.
struct ControlRequestTarget: Sendable {
	/// Prepended to each request path: empty for origin-form requests, or
	/// `http://authority` for the absolute form an HTTP proxy forwards.
	let uriPrefix: String
	/// `Proxy-Authorization` for a forwarding proxy that names credentials.
	let proxyAuthorization: String?

	static let origin = ControlRequestTarget(uriPrefix: "", proxyAuthorization: nil)

	func uri(_ path: String) -> String { uriPrefix + path }

	/// Headers a forwarding proxy needs in addition to the request's own.
	var proxyHeaders: [(String, String)] {
		proxyAuthorization.map { [("Proxy-Authorization", $0)] } ?? []
	}
}

enum ControlSocket {
	/// Where the TCP connection goes, after Go's controlhttp transport:
	/// `tshttpproxy.ProxyFromEnvironment` picks an HTTP proxy for the URL
	/// (CONNECT for https, forwarding for http); otherwise netns's dialer uses
	/// an `ALL_PROXY` SOCKS5 proxy for the dialed host.
	enum Route {
		case direct
		/// A tunnel to the control server through a proxy.
		case tunnel(ProxyURL, ProxyRequest)
		/// Plain HTTP requests sent to a forwarding proxy in absolute form.
		case forward(ProxyURL)
	}

	static func route(
		endpoint: ControlEndpoint,
		address: SocketAddress?,
		proxies: ProxyConfiguration?
	) -> Route {
		guard let proxies else { return .direct }
		let scheme = endpoint.usesTLS ? "https" : "http"
		if let proxy = proxies.httpProxy(scheme: scheme, host: endpoint.host, port: endpoint.port) {
			guard endpoint.usesTLS else { return .forward(proxy) }
			let host = endpoint.host.contains(":") ? "[\(endpoint.host)]" : endpoint.host
			return .tunnel(proxy, .connect(target: "\(host):\(endpoint.port)", authorization: proxy.basicAuthorization))
		}
		// The dial plan's address replaces DNS for the dialer, so SOCKS sees it.
		let host = address?.ipAddress ?? endpoint.host
		if let proxy = proxies.socksProxy(host: host) {
			return .tunnel(
				proxy,
				.socks5(host: host, port: endpoint.port, username: proxy.username, password: proxy.password)
			)
		}
		return .direct
	}

	static func connect<C: Clock<Duration>, Value: Sendable>(
		endpoint: ControlEndpoint,
		address: SocketAddress?,
		trustRoots: NIOSSLTrustRoots,
		proxies: ProxyConfiguration? = nil,
		attempt: ControlConnectionAttempt,
		clock: C,
		dialTimeout: Duration? = nil,
		initialize: @escaping @Sendable (any Channel, ControlRequestTarget) throws -> Value
	) async throws(RegistrationError) -> Value {
		do {
			if let address {
				guard address.ipAddress != nil, address.port == endpoint.port else {
					throw RegistrationError.invalidURL
				}
			}
			let numeric: SocketAddress?
			do {
				numeric = try SocketAddress(ipAddress: endpoint.host, port: endpoint.port)
			} catch {
				// A hostname is the expected non-numeric case; it has no IP identity to compare.
				numeric = nil
			}
			// Without SNI, NIOSSL verifies the URL IP identity against the remote IP SAN.
			if let numeric, let address, numeric != address { throw RegistrationError.invalidURL }
			let tls: NIOSSLContext?
			if endpoint.usesTLS {
				var configuration = TLSConfiguration.makeClientConfiguration()
				// Go crypto/tls clients require TLS 1.2; NIOSSL defaults to TLS 1.0.
				configuration.minimumTLSVersion = .tlsv12
				configuration.trustRoots = trustRoots
				configuration.applicationProtocols = ["http/1.1"]
				configuration.shutdownTimeout = .nanoseconds(0)
				tls = try NIOSSLContext(configuration: configuration)
			} else {
				tls = nil
			}
			let serverHostname = numeric == nil ? endpoint.host : nil
			let route = route(endpoint: endpoint, address: address, proxies: proxies)
			let target: ControlRequestTarget
			let connect: @Sendable () async throws -> any Channel
			switch route {
			case .direct:
				target = .origin
				let bootstrap = ClientBootstrap(group: MultiThreadedEventLoopGroup.singleton)
					.connectTimeout(.nanoseconds(.max))
					.channelOption(
						ChannelOptions.recvAllocator,
						value: FixedSizeRecvByteBufferAllocator(capacity: 16384)
					)
					.channelInitializer { channel in
						channel.eventLoop.makeCompletedFuture {
							try attempt.register(channel)
							if let tls {
								try channel.pipeline.syncOperations.addHandler(
									NIOSSLClientHandler(context: tls, serverHostname: serverHostname)
								)
							}
						}
					}
				let connected =
					if let address { bootstrap.connect(to: address) } else {
						bootstrap.connect(host: endpoint.host, port: endpoint.port)
					}
				// NIO may still finish DNS after cancellation. Registration above closes
				// every late candidate, and abandoning the future lets our scope exit.
				connect = { try await connected.getAbandoningOnCancel() }
			case .tunnel(let proxy, let request):
				// An IP-literal https URL has no SNI, and NIOSSL would then compare
				// the proxy's address with the certificate; refuse rather than
				// connect without the URL's identity check.
				if tls != nil, serverHostname == nil { throw RegistrationError.invalidURL }
				target = .origin
				connect = {
					let channel = try await ProxyTunnel.open(through: proxy, request) { try attempt.register($0) }
					if let tls {
						try await channel.eventLoop.submit {
							try channel.pipeline.syncOperations.addHandler(
								NIOSSLClientHandler(context: tls, serverHostname: serverHostname)
							)
						}.get()
					}
					return channel
				}
			case .forward(let proxy):
				target = ControlRequestTarget(
					uriPrefix: "http://\(endpoint.authority)",
					proxyAuthorization: proxy.basicAuthorization
				)
				connect = { try await ProxyTunnel.connect(to: proxy) { try attempt.register($0) } }
			}
			let channel: any Channel
			if let dialTimeout {
				channel = try await ControlDeadline.run(
					clock: clock,
					deadline: clock.now.advanced(by: dialTimeout),
					attempt: attempt
				) { try await connect() }
			} else {
				channel = try await connect()
			}
			try Task.checkCancellation()
			// Only the winning channel gets an async reader/writer. Initializing losing
			// DNS candidates would create writers that never enter executeThenClose.
			return try await channel.eventLoop.submit {
				guard channel.isActive else { throw RegistrationError.transport }
				return try initialize(channel, target)
			}.get()
		} catch {
			attempt.cancel()
			throw .wrapping(error)
		}
	}
}
