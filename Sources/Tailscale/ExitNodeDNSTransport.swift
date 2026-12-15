// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Every exchange uses this node's own tailnet sockets, so a public resolver is
// reached through the exit node's default route and never the local network
// (EX2). The DNS module owns the messages and DoH framing.
import BART
import Control
import DNS
import DNSNative
import NIOSSL

/// Sends one DNS query to one resolver and returns its reply. Tests replace it.
protocol DNSExchange: Sendable {
	func exchange(_ query: DNSQuery, with resolver: DNSResolver) async throws(NodeError) -> DNSResponse
}

/// The node's production transport: UDP with a TCP retry for truncated
/// replies to numeric resolvers, and DNS over HTTPS to `http://` (an exit
/// node's peer API, over WireGuard) and `https://` (TLS) resolvers.
struct NodeDNSExchange: DNSExchange {
	/// Go's resolver allows five seconds for an upstream answer.
	static let attemptTimeout = Duration.seconds(5)

	let node: TailscaleNode
	let tlsContext: NIOSSLContext?
	var timers: NodeTimers = .continuous

	/// Whether any of `resolvers` is reached over TLS.
	static func needsTLS(_ resolvers: [DNSResolver]) -> Bool {
		resolvers.contains { resolver in
			if case .https = resolver.addr { true } else { false }
		}
	}

	func exchange(_ query: DNSQuery, with resolver: DNSResolver) async throws(NodeError) -> DNSResponse {
		let node = node
		let tlsContext = tlsContext
		return try await timers.withTimeout(Self.attemptTimeout) { () async throws(NodeError) in
			switch resolver.addr {
			case .plaintext(let address):
				let remote = SocketEndpoint(address: IPAddress(address.ip.address), port: address.port)
				let reply = try await Self.udp(query, to: remote, node: node)
				guard reply.truncated else { return reply }
				return try await Self.overTCP(to: remote, node: node) {
					stream throws(DNSExchangeError<NodeError>) in
					try await DNSOverTCP.exchange(query, over: stream)
				}
			case .httpWireguard(let url):
				guard let target = DoHTarget(url, secure: false) else { throw .nameResolutionFailed }
				return try await Self.doh(
					query,
					to: target,
					at: target.literal.map { [$0] } ?? [],
					node: node,
					tls: nil
				)
			case .https(let url):
				guard let target = DoHTarget(url, secure: true), let tlsContext else { throw .nameResolutionFailed }
				let addresses = Self.bootstrap(for: resolver, target: target)
				return try await Self.doh(query, to: target, at: addresses, node: node, tls: tlsContext)
			case .tls, .other:
				// DNS over TLS (unsupported in Go too) and app-connector resolvers.
				throw .nameResolutionFailed
			}
		}
	}

	/// Go's `getDoHClientForResolver`: a known public provider's addresses,
	/// else the resolver's bootstrap addresses, else an IP literal host. A DoH
	/// server's own name is never resolved, here or by the host (EX3).
	static func bootstrap(for resolver: DNSResolver, target: DoHTarget) -> [BART::IPAddress] {
		let known = PublicDoHProviders.addresses(ofBase: target.url)
		if !known.isEmpty { return known }
		if !resolver.bootstrapResolution.isEmpty { return resolver.bootstrapResolution.map(\.address) }
		return target.literal.map { [$0] } ?? []
	}

	private static func udp(
		_ query: DNSQuery,
		to remote: SocketEndpoint,
		node: TailscaleNode
	) async throws(NodeError) -> DNSResponse {
		let local = try await node.localAddress(for: remote.address)
		return try await node.withEphemeralUDPSocket(on: local) { socket async throws(NodeError) -> DNSResponse in
			try await socket.send(query.bytes, to: remote)
			while true {
				let datagram = try await socket.receive(maximumLength: Int(DNSQuery.udpPayloadSize) + 512)
				// Replies from another address or with another ID are not answers.
				guard datagram.remote == remote, datagram.truncatedLength == nil,
					let reply = try? DNSResponse(datagram.payload, answering: query)
				else { continue }
				return reply
			}
		}
	}

	/// Runs `body` over a tailnet TCP connection to `remote`.
	private static func overTCP<R: Sendable>(
		to remote: SocketEndpoint,
		node: TailscaleNode,
		body: @Sendable (TCPStreamBytes) async throws(DNSExchangeError<NodeError>) -> R
	) async throws(NodeError) -> R {
		do throws(SocketScopeError<NodeError>) {
			return try await node.withTCPConnection(to: remote) { stream async throws(NodeError) -> R in
				do throws(DNSExchangeError<NodeError>) {
					return try await body(TCPStreamBytes(sender: stream.sender, receiver: stream.receiver))
				} catch {
					switch error {
					case .stream(let failure): throw failure
					case .resolver: throw .nameResolutionFailed
					}
				}
			}
		} catch {
			switch error {
			case .operation(let error), .body(let error), .bodyAndCleanup(let error, _): throw error
			}
		}
	}

	/// DoH to each of the server's addresses in turn.
	private static func doh(
		_ query: DNSQuery,
		to target: DoHTarget,
		at addresses: [BART::IPAddress],
		node: TailscaleNode,
		tls: NIOSSLContext?
	) async throws(NodeError) -> DNSResponse {
		guard !addresses.isEmpty else { throw .nameResolutionFailed }
		var lastError = NodeError.nameResolutionFailed
		for address in addresses {
			do throws(NodeError) {
				let remote = SocketEndpoint(address: IPAddress(address), port: target.port)
				let body = try await overTCP(to: remote, node: node) { stream throws(DNSExchangeError<NodeError>) in
					try await DoHExchange.run(query.bytes, target: target, tls: tls, over: stream)
				}
				do {
					return try DNSResponse(body, answering: query)
				} catch {
					throw NodeError.nameResolutionFailed
				}
			} catch {
				// Another of the provider's addresses may answer.
				if error == .cancelled { throw .cancelled }
				lastError = error
			}
		}
		throw lastError
	}
}

/// A tailnet TCP connection as a DNS byte stream.
struct TCPStreamBytes: DNSByteStream {
	let sender: TCPStreamSender
	let receiver: TCPStreamReceiver

	func write(_ bytes: [UInt8]) async throws(NodeError) {
		try await sender.writeAll(bytes)
	}

	func read() async throws(NodeError) -> [UInt8]? {
		try await receiver.receive()
	}
}
