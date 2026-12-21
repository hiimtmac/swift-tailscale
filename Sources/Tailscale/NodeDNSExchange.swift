// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// A resolver is reached over this node's tailnet sockets when Go's
// UseNetstackForIP would choose netstack: while an exit node is selected (its
// default route covers every address, EX2), or when the resolver's address is
// a tailnet node's or inside an accepted subnet route. Otherwise the host's
// sockets reach it, as Go's SystemDial does. The DNS module owns the messages
// and DoH framing.
import BART
import Control
import DNS
import DNSNative
import NIOCore
import NIOSSL

/// Sends one DNS query to one resolver and returns its classified reply, as
/// Go's forwarder `send` does. Tests replace it.
protocol DNSExchange: Sendable {
	func exchange(_ query: DNSQuery, with resolver: DNSResolver) async throws(NodeError) -> ResolverReply
}

/// The node's production transport: UDP and TCP raced from the start to
/// numeric resolvers, and DNS over HTTPS to `http://` (an exit node's peer
/// API, over WireGuard) and `https://` (TLS) resolvers, each over tailnet or
/// host sockets as ``TailscaleNode/reachesOverTailnet(_:)`` decides per
/// address. The caller bounds the whole lookup (Go's ten-second
/// `dnsQueryTimeout`).
struct NodeDNSExchange: DNSExchange {
	/// Go's `tcpQueryTimeout`, matching `dig`'s default.
	static let tcpTimeout = Duration.seconds(5)

	let node: TailscaleNode
	let tlsContext: NIOSSLContext?
	var timers: NodeTimers = .continuous

	/// Whether any of `resolvers` is reached over TLS.
	static func needsTLS(_ resolvers: [DNSResolver]) -> Bool {
		resolvers.contains { resolver in
			if case .https = resolver.addr { true } else { false }
		}
	}

	func exchange(_ query: DNSQuery, with resolver: DNSResolver) async throws(NodeError) -> ResolverReply {
		switch resolver.addr {
		case .plaintext(let address):
			let remote = SocketEndpoint(address: IPAddress(address.ip.address), port: address.port)
			return try await Self.udpAndTCP(query, to: remote, node: node, timers: timers)
		case .httpWireguard(let url):
			guard let target = DoHTarget(url, secure: false) else { throw .nameResolutionFailed }
			// Go's sendDoH returns any 200 reply, whatever its RCODE.
			return try await .answer(
				Self.doh(query, to: target, at: target.literal.map { [$0] } ?? [], node: node, tls: nil)
			)
		case .https(let url):
			guard let target = DoHTarget(url, secure: true), let tlsContext else { throw .nameResolutionFailed }
			let addresses = Self.bootstrap(for: resolver, target: target)
			return try await .answer(Self.doh(query, to: target, at: addresses, node: node, tls: tlsContext))
		case .tls, .other:
			// DNS over TLS (unsupported in Go too) and app-connector resolvers.
			throw .nameResolutionFailed
		}
	}

	private enum Arm: Sendable {
		case udp(Result<DNSResponse, NodeError>)
		case tcp(Result<DNSResponse, NodeError>)
	}

	/// Go's `send` for a TCP-family query, as tsnet's lookups are: the UDP
	/// and TCP queries start together (`race.New` with no delay). A UDP
	/// SERVFAIL or REFUSED ends the race at once; a truncated UDP reply waits
	/// for TCP and is the answer if TCP fails. A TCP SERVFAIL or REFUSED waits
	/// for the UDP query. TCP has Go's five-second limit; UDP waits for the
	/// caller's.
	private static func udpAndTCP(
		_ query: DNSQuery,
		to remote: SocketEndpoint,
		node: TailscaleNode,
		timers: NodeTimers
	) async throws(NodeError) -> ResolverReply {
		let outcome = await withTaskGroup(of: Arm.self) { group -> Result<ResolverReply, NodeError> in
			group.addTask {
				do throws(NodeError) {
					return try await .udp(.success(udp(query, to: remote, node: node)))
				} catch {
					return .udp(.failure(error))
				}
			}
			group.addTask {
				do throws(NodeError) {
					let reply = try await timers.withTimeout(tcpTimeout) { () async throws(NodeError) in
						try await overTCP(to: remote, node: node) { stream throws(DNSExchangeError<NodeError>) in
							try await DNSOverTCP.exchange(query, over: stream)
						}
					}
					return .tcp(.success(reply))
				} catch {
					return .tcp(.failure(error))
				}
			}
			var truncated: DNSResponse?
			var soft: DNSResponse?
			var firstError: NodeError?
			while let arm = await group.next() {
				switch arm {
				case .udp(.success(let reply)):
					let classified = ResolverReply(classifying: reply)
					if case .rcode = classified {
						group.cancelAll()
						return .success(classified)
					}
					guard reply.truncated else {
						group.cancelAll()
						return .success(classified)
					}
					truncated = reply
				case .tcp(.success(let reply)):
					let classified = ResolverReply(classifying: reply)
					guard case .rcode = classified else {
						group.cancelAll()
						return .success(classified)
					}
					soft = reply
				case .udp(.failure(let error)), .tcp(.failure(let error)):
					firstError = firstError ?? error
				}
			}
			// Both arms failed: Go returns a truncated UDP reply before any error.
			if let truncated { return .success(.answer(truncated)) }
			if let soft { return .success(.rcode(soft)) }
			return .failure(firstError ?? .nameResolutionFailed)
		}
		return try outcome.get()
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
		guard await node.reachesOverTailnet(remote.address) else {
			let address = try remote.hostSocketAddress()
			do throws(HostDNSError) {
				return try await HostDNS.udp(query, to: address)
			} catch {
				throw NodeError(error)
			}
		}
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

	/// Runs `body` over a TCP connection to `remote`, over tailnet or host
	/// sockets.
	private static func overTCP<R: Sendable>(
		to remote: SocketEndpoint,
		node: TailscaleNode,
		body: @Sendable (ResolverStream) async throws(DNSExchangeError<NodeError>) -> R
	) async throws(NodeError) -> R {
		guard await node.reachesOverTailnet(remote.address) else {
			return try await overHostTCP(to: remote, body: body)
		}
		do throws(SocketScopeError<NodeError>) {
			return try await node.withTCPConnection(to: remote) { stream async throws(NodeError) -> R in
				do throws(DNSExchangeError<NodeError>) {
					return try await body(.tailnet(TCPStreamBytes(sender: stream.sender, receiver: stream.receiver)))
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

	private static func overHostTCP<R: Sendable>(
		to remote: SocketEndpoint,
		body: @Sendable (ResolverStream) async throws(DNSExchangeError<NodeError>) -> R
	) async throws(NodeError) -> R {
		let address = try remote.hostSocketAddress()
		let result: Result<R, NodeError>
		do throws(DNSExchangeError<HostDNSError>) {
			// The body's own failures cross the host stream's error type as a result.
			result = try await HostDNS.withConnection(to: address) {
				stream throws(DNSExchangeError<HostDNSError>) -> Result<R, NodeError> in
				do throws(DNSExchangeError<NodeError>) {
					return try await .success(body(.host(stream)))
				} catch {
					switch error {
					case .stream(let failure): return .failure(failure)
					case .resolver: return .failure(.nameResolutionFailed)
					}
				}
			}
		} catch {
			switch error {
			case .stream(let failure): throw NodeError(failure)
			case .resolver: throw .nameResolutionFailed
			}
		}
		return try result.get()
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

/// A resolver connection over tailnet or host sockets.
enum ResolverStream: DNSByteStream {
	case tailnet(TCPStreamBytes)
	case host(HostDNSStream)

	func write(_ bytes: [UInt8]) async throws(NodeError) {
		switch self {
		case .tailnet(let stream): try await stream.write(bytes)
		case .host(let stream):
			do throws(HostDNSError) {
				try await stream.write(bytes)
			} catch {
				throw NodeError(error)
			}
		}
	}

	func read() async throws(NodeError) -> [UInt8]? {
		switch self {
		case .tailnet(let stream): return try await stream.read()
		case .host(let stream):
			do throws(HostDNSError) {
				return try await stream.read()
			} catch {
				throw NodeError(error)
			}
		}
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

extension NodeError {
	/// A host-socket DNS failure: cancellation, or a failed resolver.
	init(_ error: HostDNSError) {
		switch error {
		case .cancelled: self = .cancelled
		case .io: self = .nameResolutionFailed
		}
	}
}

extension SocketEndpoint {
	/// This endpoint as a host socket address.
	func hostSocketAddress() throws(NodeError) -> SocketAddress {
		do {
			return try SocketAddress(ipAddress: address.description, port: Int(port))
		} catch {
			throw .invalidAddress
		}
	}
}
