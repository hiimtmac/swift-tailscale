// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// The proxy dial shared by DERP (tailscale.com 6a92f86aceb2 derphttp
// dialNodeUsingProxy) and control (controlhttp's transport with
// tshttpproxy.ProxyFromEnvironment, plus netns's ALL_PROXY SOCKS5 dialer).
import Control
package import NIOCore
import NIOPosix
import NIOSSL

package enum ProxyTunnel {
	/// Connects to `proxy`, over TLS verified by the system roots for an
	/// `https` proxy URL as Go's transport does, then asks it for `request`.
	/// `register` runs in the channel initializer, so the caller's attempt can
	/// close the channel on cancellation. The caller owns deadlines.
	package static func open(
		through proxy: ProxyURL,
		_ request: ProxyRequest,
		register: @escaping @Sendable (any Channel) throws -> Void
	) async throws -> any Channel {
		let channel = try await connect(to: proxy, register: register)
		let opened = try await channel.eventLoop.submit {
			try ProxyHandshake.install(on: channel, request)
		}.getAbandoningOnCancel()
		try await opened.getAbandoningOnCancel()
		return channel
	}

	/// A connection to the proxy itself, for requests it forwards.
	package static func connect(
		to proxy: ProxyURL,
		register: @escaping @Sendable (any Channel) throws -> Void
	) async throws -> any Channel {
		let proxyTLS: NIOSSLContext?
		if proxy.scheme == "https" {
			var configuration = TLSConfiguration.makeClientConfiguration()
			// Go crypto/tls clients require TLS 1.2; NIOSSL defaults to TLS 1.0.
			configuration.minimumTLSVersion = .tlsv12
			configuration.shutdownTimeout = .nanoseconds(0)
			proxyTLS = try NIOSSLContext(configuration: configuration)
		} else {
			proxyTLS = nil
		}
		// An IP-literal proxy gets no SNI; NIOSSL then checks the remote IP.
		let serverName = (try? IPAddressText(proxy.host)) == nil ? proxy.host : nil
		return try await ClientBootstrap(group: MultiThreadedEventLoopGroup.singleton)
			.connectTimeout(.nanoseconds(.max))
			.channelInitializer { channel in
				channel.eventLoop.makeCompletedFuture {
					try register(channel)
					if let proxyTLS {
						try channel.pipeline.syncOperations.addHandler(
							NIOSSLClientHandler(context: proxyTLS, serverHostname: serverName)
						)
					}
				}
			}
			.connect(host: proxy.host, port: proxy.effectivePort)
			.getAbandoningOnCancel()
	}

	/// Event-loop-only: sends `CONNECT target` on a channel connected (and, for
	/// an `https` proxy, TLS-wrapped) to `proxy`, for HTTP clients that build
	/// their own pipeline (Tailcat's DERP map fetch). The future completes once
	/// the tunnel is open and the pipeline is ready for the target's TLS.
	package static func installConnect(
		on channel: any Channel,
		target: String,
		proxy: ProxyURL
	) throws -> EventLoopFuture<Void> {
		try ProxyHandshake.install(on: channel, .connect(target: target, authorization: proxy.basicAuthorization))
	}
}
