// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// DNS over HTTPS and DNS over TCP framing against in-memory servers: the
// request shape and checks of Go v1.104.7 net/tsdial/dohclient.go (POST,
// application/dns-message both ways, status 200), TLS name verification, and
// RFC 7766 length-prefixed TCP. The node's socket integration is tested in
// TailscaleTests.
import BART
import Control
import DNS
import DNSNative
import NIOCore
import NIOEmbedded
import NIOSSL
import Synchronization
import TailscaleTestSupport
import Testing

@Suite("DNS over HTTPS and TCP framing", .timeLimit(.minutes(1)))
struct DoHExchangeTests {
	static let target = DoHTarget("http://100.64.0.2:4567/dns-query", secure: false)!

	@Test("DoH posts the query over HTTP/1.1 and returns the reply body")
	func http() async throws {
		let query = try DNSQuery(id: 0x1234, name: "www.example.com", type: .a)
		let (client, server) = MemoryStream.pair()
		async let head = Self.answer(over: server, with: Self.response(body: Self.reply(to: query)))
		let body = try await DoHExchange.run(query.bytes, target: Self.target, tls: nil, over: client)
		let response = try DNSResponse(body, answering: query)
		#expect(try response.addresses(for: query).addresses == [address("192.0.2.7")])
		let request = try await head
		#expect(request.first == "POST /dns-query HTTP/1.1")
		#expect(request.contains("Host: 100.64.0.2:4567"))
		#expect(request.contains("Content-Type: application/dns-message"))
	}

	@Test(
		"An error status or wrong content type is refused",
		arguments: [
			"HTTP/1.1 403 Forbidden\r\nContent-Type: application/dns-message\r\nContent-Length: 0\r\n\r\n",
			"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nno",
		]
	)
	func refused(response: String) async throws {
		let (client, server) = MemoryStream.pair()
		async let served = Self.answer(over: server, with: Array(response.utf8))
		await #expect(throws: DNSExchangeError<Never>.self) {
			try await DoHExchange.run([1, 2, 3], target: Self.target, tls: nil, over: client)
		}
		_ = try await served
	}

	@Test("A reply without a length ends at the server's close")
	func closeDelimited() async throws {
		let query = try DNSQuery(id: 7, name: "example.com", type: .a)
		let (client, server) = MemoryStream.pair()
		let reply = Self.reply(to: query)
		let head = "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nConnection: close\r\n\r\n"
		async let served = Self.answer(over: server, with: Array(head.utf8) + reply)
		#expect(try await DoHExchange.run(query.bytes, target: Self.target, tls: nil, over: client) == reply)
		_ = try await served
	}

	@Test("An https resolver verifies the server's name and posts over TLS")
	func https() async throws {
		let query = try DNSQuery(id: 0x5151, name: "secure.example", type: .a)
		let target = try #require(DoHTarget("https://localhost:4443/dns-query", secure: true))
		let (client, server) = MemoryStream.pair()
		async let head = Self.answerTLS(over: server, with: Self.response(body: Self.reply(to: query)))
		let body = try await DoHExchange.run(query.bytes, target: target, tls: Self.clientContext(), over: client)
		#expect(try DNSResponse(body, answering: query).addresses(for: query).addresses == [address("192.0.2.7")])
		let request = try await head
		#expect(request.first == "POST /dns-query HTTP/1.1")
		#expect(request.contains("Host: localhost:4443"))
	}

	@Test("A certificate for another name is refused")
	func wrongName() async throws {
		let target = try #require(DoHTarget("https://doh.example/dns-query", secure: true))
		let (client, server) = MemoryStream.pair()
		async let served = try? await Self.answerTLS(over: server, with: [])
		await #expect(throws: DNSExchangeError<Never>.self) {
			try await DoHExchange.run([1, 2, 3], target: target, tls: Self.clientContext(), over: client)
		}
		await client.close()
		_ = await served
	}

	@Test(
		"An IP-literal https resolver is verified against its own address, without SNI",
		arguments: ["https://192.0.2.10/dns-query", "https://[2001:db8::10]:8443/dns-query"]
	)
	func ipLiteral(url: String) async throws {
		let query = try DNSQuery(id: 0x1010, name: "literal.example", type: .a)
		let target = try #require(DoHTarget(url, secure: true))
		let (client, server) = MemoryStream.pair()
		async let head = Self.answerTLS(over: server, with: Self.response(body: Self.reply(to: query)), identity: .ip)
		let body = try await DoHExchange.run(
			query.bytes,
			target: target,
			tls: Self.clientContext(identity: .ip),
			over: client
		)
		#expect(try DNSResponse(body, answering: query).addresses(for: query).addresses == [address("192.0.2.7")])
		_ = try await head
	}

	@Test(
		"A certificate without the resolver's IP is refused",
		arguments: ["https://192.0.2.11/dns-query", "https://[2001:db8::11]/dns-query"]
	)
	func wrongAddress(url: String) async throws {
		let target = try #require(DoHTarget(url, secure: true))
		let (client, server) = MemoryStream.pair()
		async let served = try? await Self.answerTLS(over: server, with: [], identity: .ip)
		await #expect(throws: DNSExchangeError<Never>.self) {
			try await DoHExchange.run([1, 2, 3], target: target, tls: Self.clientContext(identity: .ip), over: client)
		}
		await client.close()
		_ = await served
	}

	@Test("The pipeline's handlers see the connection end once before it is finished", arguments: [false, true])
	func singleEnd(peerClosed: Bool) async throws {
		let recorder = InactiveRecorder()
		let pipeline = try await ConfinedPipeline.make { channel in
			try channel.pipeline.syncOperations.addHandler(recorder)
		}
		if peerClosed {
			_ = try await pipeline.step(inbound: [1], closed: true, as: ByteBuffer.self)
			#expect(recorder.count.withLock { $0 } == 1)
			// A repeated close step is not a second end.
			_ = try await pipeline.step(inbound: nil, closed: true, as: ByteBuffer.self)
			#expect(recorder.count.withLock { $0 } == 1)
		}
		await pipeline.close()
		// The manual end, then the embedded channel's own close in finish().
		#expect(recorder.count.withLock { $0 } == 2)
	}

	@Test("DNS over TCP sends a length-prefixed query and reads a split reply")
	func tcp() async throws {
		let query = try DNSQuery(id: 0x0BAD, name: "big.example", type: .a)
		let reply = Self.reply(to: query)
		let (client, server) = MemoryStream.pair()
		async let sent: [UInt8]? = server.read()
		async let response = DNSOverTCP.exchange(query, over: client)
		#expect(try await sent == [0, UInt8(query.bytes.count)] + query.bytes)
		// The length and message arrive in separate segments.
		await server.write([0, UInt8(reply.count)])
		await server.write(reply)
		#expect(try await response.addresses(for: query).addresses == [address("192.0.2.7")])
	}

	@Test("DoH URLs parse as Go's url.Parse reads them")
	func targets() throws {
		let peer = try #require(DoHTarget("http://[fd7a::2]:4567/dns-query", secure: false))
		#expect(try peer.literal == address("fd7a::2"))
		#expect(peer.port == 4567)
		#expect(peer.hostHeader == "[fd7a::2]:4567")
		let google = try #require(DoHTarget("https://dns.google/dns-query", secure: true))
		#expect(google.host == "dns.google" && google.port == 443 && google.path == "/dns-query")
		#expect(google.hostHeader == "dns.google")
		#expect(DoHTarget("https://user@dns.example/", secure: true) == nil)
		#expect(DoHTarget("http://dns.example/", secure: true) == nil)
	}

	@Test("Known public DoH providers bootstrap without DNS, as Go's publicdns does")
	func publicProviders() throws {
		#expect(
			try PublicDoHProviders.addresses(ofBase: "https://dns.google/dns-query")
				== (["8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844"].map(address))
		)
		#expect(
			try PublicDoHProviders.addresses(ofBase: "https://dns.nextdns.io/abc123")
				== (["45.90.28.0", "45.90.30.0", "2a07:a8c0::ab:c123", "2a07:a8c1::ab:c123"].map(address))
		)
		#expect(PublicDoHProviders.addresses(ofBase: "https://dns.controld.com/xyz").count == 4)
		#expect(PublicDoHProviders.addresses(ofBase: "https://dns.example/dns-query").isEmpty)
	}

	// MARK: Servers

	static func reply(to query: DNSQuery) -> [UInt8] {
		var bytes = DNSMessageTests.header(id: query.id, answers: 1) + DNSMessageTests.question(query)
		bytes += [0xC0, 12, 0, 1, 0, 1] + DNSMessageTests.ttl(60) + [0, 4, 192, 0, 2, 7]
		return bytes
	}

	static func response(body: [UInt8]) -> [UInt8] {
		Array(
			("HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n"
				+ "Content-Length: \(body.count)\r\nConnection: close\r\n\r\n").utf8
		) + body
	}

	static func clientContext(identity: Identity = .localhost) throws -> NIOSSLContext {
		var configuration = TLSConfiguration.makeClientConfiguration()
		configuration.trustRoots = try .certificates([
			NIOSSLCertificate(bytes: Array(identity.ca.utf8), format: .pem)
		])
		return try NIOSSLContext(configuration: configuration)
	}

	/// Reads a request head and its body, answers with `response`, and closes.
	static func answer(over stream: MemoryStream, with response: [UInt8]) async throws -> [String] {
		var received: [UInt8] = []
		while let chunk = await stream.read() {
			received += chunk
			if let head = requestHead(received) {
				await stream.write(response)
				await stream.close()
				return head
			}
		}
		return []
	}

	/// The server certificate: the shared localhost one, or one naming
	/// 192.0.2.10 and 2001:db8::10.
	enum Identity {
		case localhost
		case ip

		var ca: String { self == .ip ? IPTLSFixtures.ca : TLSFixtures.ca }
		var certificate: String { self == .ip ? IPTLSFixtures.certificate : TLSFixtures.certificate }
		var privateKey: String { self == .ip ? IPTLSFixtures.privateKey : TLSFixtures.privateKey }
	}

	/// The same over TLS.
	static func answerTLS(
		over stream: MemoryStream,
		with response: [UInt8],
		identity: Identity = .localhost
	) async throws -> [String] {
		let context = try NIOSSLContext(
			configuration: .makeServerConfiguration(
				certificateChain: [
					.certificate(NIOSSLCertificate(bytes: Array(identity.certificate.utf8), format: .pem))
				],
				privateKey: .privateKey(NIOSSLPrivateKey(bytes: Array(identity.privateKey.utf8), format: .pem))
			)
		)
		let pipeline = try await ConfinedPipeline.make { channel in
			try channel.pipeline.syncOperations.addHandler(NIOSSLServerHandler(context: context))
		}
		var plaintext: [UInt8] = []
		var inbound: [UInt8]?
		while true {
			let output = try await pipeline.step(inbound: inbound, as: ByteBuffer.self)
			if !output.outbound.isEmpty { await stream.write(output.outbound) }
			for part in output.parts { plaintext += Array(buffer: part) }
			if let head = requestHead(plaintext) {
				try await pipeline.write(ByteBuffer(bytes: response))
				try await stream.write(pipeline.step(inbound: nil, as: ByteBuffer.self).outbound)
				await pipeline.close()
				await stream.close()
				return head
			}
			guard let bytes = await stream.read() else {
				await pipeline.close()
				throw DNSExchangeError<Never>.resolver
			}
			inbound = bytes
		}
	}

	/// The head lines once a complete request (head and Content-Length body) arrived.
	static func requestHead(_ bytes: [UInt8]) -> [String]? {
		guard let end = bytes.firstRange(of: Array("\r\n\r\n".utf8)) else { return nil }
		let head = String(decoding: bytes[..<end.lowerBound], as: UTF8.self).split(separator: "\r\n").map(String.init)
		let length =
			head.compactMap { line -> Int? in
				guard line.lowercased().hasPrefix("content-length:") else { return nil }
				return Int(line.dropFirst("content-length:".count).drop(while: \.isWhitespace))
			}.first ?? 0
		return bytes.count >= end.upperBound + length ? head : nil
	}
}

/// One direction of an in-memory connection.
actor MemoryPipe {
	private var chunks: [[UInt8]] = []
	private var closed = false
	private var waiter: CheckedContinuation<[UInt8]?, Never>?

	func write(_ bytes: [UInt8]) {
		guard !closed else { return }
		if let waiter {
			self.waiter = nil
			waiter.resume(returning: bytes)
		} else {
			chunks.append(bytes)
		}
	}

	func close() {
		closed = true
		if let waiter {
			self.waiter = nil
			waiter.resume(returning: nil)
		}
	}

	func read() async -> [UInt8]? {
		if !chunks.isEmpty { return chunks.removeFirst() }
		if closed { return nil }
		return await withCheckedContinuation { waiter = $0 }
	}
}

/// One end of an in-memory duplex connection.
struct MemoryStream: DNSByteStream {
	typealias Failure = Never

	let inbound: MemoryPipe
	let outbound: MemoryPipe

	static func pair() -> (MemoryStream, MemoryStream) {
		let (a, b) = (MemoryPipe(), MemoryPipe())
		return (MemoryStream(inbound: a, outbound: b), MemoryStream(inbound: b, outbound: a))
	}

	func write(_ bytes: [UInt8]) async {
		await outbound.write(bytes)
	}

	func read() async -> [UInt8]? {
		await inbound.read()
	}

	/// Finishes sending, as a TCP half-close does.
	func close() async {
		await outbound.close()
	}
}

/// Counts the inactive events that reach the end of a pipeline.
private final class InactiveRecorder: ChannelInboundHandler, Sendable {
	typealias InboundIn = ByteBuffer
	let count = Mutex(0)

	func channelInactive(context: ChannelHandlerContext) {
		count.withLock { $0 += 1 }
		context.fireChannelInactive()
	}
}
