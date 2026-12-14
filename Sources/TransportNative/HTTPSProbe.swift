// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// ts_netcheck::https and ts_derp::dial at tailscale-rs 850e4b73, using scoped SwiftNIO I/O.
package import BART
package import Control
package import ControlNative
package import NIOCore
import NIOHTTP1
import NIOPosix
package import NIOSSL
import PlatformFoundation

package enum HTTPSProbe {
	package static func measure<C: Clock<Duration>>(
		server: DerpServer,
		configuration: HTTPSLatencyConfiguration = .init(),
		clock: C,
		trustRoots: NIOSSLTrustRoots = .default,
		contexts: HTTPSProbeContexts? = nil,
		proxies: ProxyConfiguration? = nil
	) async -> ServerLatency? {
		guard configuration.sampleCount > 0, configuration.warmupCount >= 0,
			!Task.isCancelled, !server.stunOnly, validName(server.hostname),
			let identity = certificateName(server)
		else { return nil }
		let ipIdentity = identityAddress(identity)
		guard validName(identity) || ipIdentity != nil else { return nil }
		let attempts = [LatencyConnectionAttempt(), LatencyConnectionAttempt()]
		defer { for attempt in attempts { attempt.cancel() } }
		do {
			return try await withTaskCancellationHandler {
				let channel = await race(server, ipv4: attempts[0], ipv6: attempts[1], proxies: proxies)
				guard let channel, !Task.isCancelled, let remote = channel.remoteAddress else { return nil }
				for attempt in attempts { attempt.closeExcept(channel) }
				// `contexts` carries its own trust roots, replacing `trustRoots`.
				let context =
					try contexts?.context(verifyingHostname: ipIdentity == nil)
					?? NIOSSLContext(
						configuration: tlsConfiguration(trustRoots: trustRoots, verifyingHostname: ipIdentity == nil)
					)
				let (socket, handshake) = try await channel.eventLoop.submit {
					try configure(
						on: channel,
						context: context,
						serverName: ipIdentity == nil ? identity : nil,
						pin: certificatePin(server)
					)
				}.get()
				return try await socket.executeThenClose { input, output in
					try await handshake.getAbandoningOnCancel()
					if let ipIdentity {
						guard try await peerCertificate(on: channel, matches: ipIdentity) else {
							throw NetworkCheckError.io
						}
					}
					var client = LatencyHTTPConnection(
						input: input,
						output: output,
						hostname: server.hostname
					)
					let latency = try await HTTPSLatency.measure(
						client: &client,
						clock: clock,
						configuration: configuration
					)
					return ServerLatency(latency: latency, remote: remote)
				}
			} onCancel: {
				for attempt in attempts { attempt.cancel() }
			}
		} catch {
			return nil
		}
	}

	/// Event-loop-only setup. Cancellation may have closed TCP while this
	/// operation was queued; every failure must settle the handshake promise.
	static func configure(
		on channel: any Channel,
		context: NIOSSLContext,
		serverName: String?,
		pin: String? = nil
	) throws(NetworkCheckError) -> (
		NIOAsyncChannel<HTTPClientResponsePart, HTTPClientRequestPart>, EventLoopFuture<Void>
	) {
		guard channel.isActive else { throw .io }
		let tls: (handshake: LatencyTLSHandshake, completion: EventLoopFuture<Void>)
		do {
			tls = try installTLS(
				on: channel,
				context: context,
				serverName: serverName,
				pin: pin,
				followedBy: [
					HTTPRequestEncoder(),
					ByteToMessageHandler(HTTPResponseDecoder(leftOverBytesStrategy: .dropBytes)),
				]
			)
		} catch {
			throw .io
		}
		do {
			let socket = try NIOAsyncChannel<HTTPClientResponsePart, HTTPClientRequestPart>(
				wrappingChannelSynchronously: channel
			)
			return (socket, tls.completion)
		} catch {
			tls.handshake.fail(error)
			throw .io
		}
	}

	/// Race the server's IPv4 and IPv6 TCP dials; the first connected channel
	/// wins. Callers freeze the attempts with `closeExcept` once they accept it.
	///
	/// With an HTTP CONNECT proxy for the server's TLS name, Go's derphttp
	/// (`dialNodeUsingProxy`) opens one tunnel to the node's host name instead;
	/// otherwise each dial may go through an `ALL_PROXY` SOCKS5 proxy.
	static func race(
		_ server: DerpServer,
		ipv4: LatencyConnectionAttempt,
		ipv6: LatencyConnectionAttempt,
		proxies: ProxyConfiguration? = nil
	) async -> (any Channel)? {
		if let proxies, let proxy = proxies.httpProxy(scheme: "https", host: certificateName(server) ?? server.hostname)
		{
			guard validName(server.hostname) else { return nil }
			let port = server.derpPort == 0 ? 443 : Int(server.derpPort)
			return await tunnel(
				through: proxy,
				.connect(target: "\(server.hostname):\(port)", authorization: proxy.basicAuthorization),
				attempt: ipv4
			)
		}
		// swiftformat:disable:next redundantParens
		return await withTaskGroup(of: (any Channel)?.self) { group in
			group.addTask { await dial(server.ipv4, server: server, attempt: ipv4, proxies: proxies) }
			group.addTask { await dial(server.ipv6, server: server, attempt: ipv6, proxies: proxies) }
			var winner: any Channel?
			while let result = await group.next() {
				if let result {
					winner = result
					break
				}
			}
			group.cancelAll()
			return winner
		}
	}

	/// Keep chain verification. NIOSSL's built-in IP check uses the TCP remote
	/// address; Rust instead verifies the configured CertName IP. Without
	/// hostname verification, `peerCertificate(on:matches:)` is mandatory
	/// before any HTTP request.
	package static func tlsConfiguration(
		trustRoots: NIOSSLTrustRoots,
		verifyingHostname: Bool
	) -> TLSConfiguration {
		var tls = TLSConfiguration.makeClientConfiguration()
		// Go crypto/tls clients require TLS 1.2; NIOSSL defaults to TLS 1.0.
		tls.minimumTLSVersion = .tlsv12
		tls.trustRoots = trustRoots
		if !verifyingHostname { tls.certificateVerification = .noHostnameVerification }
		tls.applicationProtocols = ["http/1.1"]
		tls.shutdownTimeout = .nanoseconds(0)
		return tls
	}

	/// Event-loop-only. Installs verified TLS; the future completes with the
	/// handshake and fails if it fails or the channel closes first.
	package static func installTLS(
		on channel: any Channel,
		context: NIOSSLContext,
		serverName: String?
	) throws -> EventLoopFuture<Void> {
		try installTLS(on: channel, context: context, serverName: serverName, pin: nil).completion
	}

	/// Event-loop-only. Installs TLS, its handshake observer and `handlers`.
	/// A failure settles the handshake promise before rethrowing; callers that
	/// fail afterwards settle it through the returned observer.
	/// With `pin`, the certificate is accepted only by ``PinnedCertificate``
	/// during the handshake, replacing chain and name verification (D16).
	static func installTLS(
		on channel: any Channel,
		context: NIOSSLContext,
		serverName: String?,
		pin: String? = nil,
		followedBy handlers: [any ChannelHandler] = []
	) throws -> (handshake: LatencyTLSHandshake, completion: EventLoopFuture<Void>) {
		let promise = channel.eventLoop.makePromise(of: Void.self)
		let handshake = LatencyTLSHandshake(promise)
		do {
			let client: NIOSSLClientHandler
			if let pin {
				let hostname = serverName ?? ""
				client = try NIOSSLClientHandler(context: context, serverHostname: serverName) { chain, result in
					let now = Int64(Date().timeIntervalSince1970)
					let verified = PinnedCertificate.verify(chain, sha256Hex: pin, hostname: hostname, now: now)
					result.succeed(verified ? .certificateVerified : .failed)
				}
			} else {
				client = try NIOSSLClientHandler(context: context, serverHostname: serverName)
			}
			let tls: [any ChannelHandler] = [client, handshake]
			try channel.pipeline.syncOperations.addHandlers(tls + handlers)
			return (handshake, promise.futureResult)
		} catch {
			handshake.fail(error)
			throw error
		}
	}

	/// The exact IP SAN check for a configured IP certificate identity.
	package static func peerCertificate(
		on channel: any Channel,
		matches address: IPAddress
	) async throws -> Bool {
		guard let certificate = try await channel.nioSSL_peerCertificate().getAbandoningOnCancel() else {
			return false
		}
		return LatencyCertificateIdentity.matches(certificate, address: address)
	}

	static func dial<F: IPFamily>(
		_ usage: DerpIPUsage<F>,
		server: DerpServer,
		attempt: LatencyConnectionAttempt,
		proxies: ProxyConfiguration? = nil
	) async -> (any Channel)? {
		guard usage != .disabled, !Task.isCancelled else { return nil }
		let port = server.derpPort == 0 ? 443 : Int(server.derpPort)
		// x/net/proxy: the dial's own host, an address or the name the proxy resolves.
		let host: String
		switch usage {
		case .disabled: return nil
		case .fixed(let ip): host = ip.text
		case .useDNS: host = server.hostname
		}
		if let socks = proxies?.socksProxy(host: host) {
			return await tunnel(
				through: socks,
				.socks5(host: host, port: port, username: socks.username, password: socks.password),
				attempt: attempt
			)
		}
		do {
			return try await withTaskCancellationHandler {
				let bootstrap = ClientBootstrap(group: MultiThreadedEventLoopGroup.singleton)
					// Callers own the deadline: DERPLatency's region deadline (NC2) or
					// the relay connection's setup deadline.
					.connectTimeout(.nanoseconds(.max))
					.channelInitializer { channel in
						channel.eventLoop.makeCompletedFuture { try attempt.register(channel) }
					}
				switch usage {
				case .disabled: return nil
				case .fixed(let ip):
					return try await bootstrap.connect(to: ip.socketAddress(port: port))
						.getAbandoningOnCancel()
				case .useDNS:
					// Rust resolves all families for each UseDns entry, rather than
					// restricting DNS results to the entry's nominal family.
					return try await bootstrap.connect(host: server.hostname, port: port)
						.getAbandoningOnCancel()
				}
			} onCancel: {
				attempt.cancel()
			}
		} catch {
			attempt.cancel()
			return nil
		}
	}

	/// A TCP connection to `proxy` with a tunnel opened through it, ready for
	/// TLS to the server. An `https` proxy is itself reached over TLS, verified
	/// with the default roots as Go's `tls.Dialer` does.
	static func tunnel(
		through proxy: ProxyURL,
		_ request: ProxyRequest,
		attempt: LatencyConnectionAttempt
	) async -> (any Channel)? {
		guard !Task.isCancelled else { return nil }
		do {
			return try await withTaskCancellationHandler {
				try await ProxyTunnel.open(through: proxy, request) { try attempt.register($0) }
			} onCancel: {
				attempt.cancel()
			}
		} catch {
			attempt.cancel()
			return nil
		}
	}

	/// The name the certificate is verified against: `CertName` when set, else
	/// the hostname. A `sha256-raw:` pin is verified by ``PinnedCertificate``
	/// instead, with the hostname as the server name, as Go's derphttp does (D16).
	package static func certificateName(_ server: DerpServer) -> String? {
		let name = server.certName
		guard !name.isEmpty, !name.hasPrefix(pinPrefix) else { return server.hostname }
		return name
	}

	/// D16: the pin text of a `sha256-raw:` certificate name, exactly as Go
	/// compares it (no trimming, case-sensitive), or nil for an ordinary name.
	package static func certificatePin(_ server: DerpServer) -> String? {
		guard server.certName.hasPrefix(pinPrefix) else { return nil }
		return String(server.certName.dropFirst(pinPrefix.count))
	}

	/// The D16 certificate pin prefix.
	private static let pinPrefix = "sha256-raw:"

	/// An IP-literal certificate identity is verified against IP SANs instead
	/// of being sent as SNI.
	package static func identityAddress(_ identity: String) -> IPAddress? {
		do {
			return try IPAddressText(identity).address
		} catch {
			// Not an IP literal: the identity must instead be a valid DNS name.
			return nil
		}
	}

	static func validName(_ name: String) -> Bool {
		!name.isEmpty
			&& name.utf8.allSatisfy {
				// ASCII letters, digits, '-' and '.'.
				(65...90).contains($0) || (97...122).contains($0) || (48...57).contains($0) || $0 == 45
					|| $0 == 46
			}
	}
}
