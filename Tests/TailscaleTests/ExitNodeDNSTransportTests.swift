// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// The node's forwarded-lookup transports over its own tailnet sockets, against
// servers on the loopback test runtime: DNS over HTTPS and UDP with Go's TCP
// retry after a truncated reply. The DNS framing itself is tested in DNSTests.
import Control
import DNS
import Testing

@testable import Tailscale

@Suite("Forwarded DNS transports over tailnet sockets", .timeLimit(.minutes(1)))
struct ExitNodeDNSTransportTests {
	@Test("Only a resolver list with an https resolver needs the TLS context")
	func tlsOnlyForHTTPS() throws {
		let udp = DNSResolver(addr: .plaintext(try SocketAddressText("192.0.2.53:53")))
		let peerAPI = DNSResolver(addr: .httpWireguard("http://100.64.0.1:4567/dns-query"))
		let https = DNSResolver(addr: .https("https://dns.example/dns-query"))
		#expect(!NodeDNSExchange.needsTLS([]))
		#expect(!NodeDNSExchange.needsTLS([udp, peerAPI]))
		#expect(NodeDNSExchange.needsTLS([udp, https]))
	}

	@Test("DoH posts the query over HTTP/1.1 and returns the reply body")
	func doh() async throws {
		try await TailscaleNode.withLocalTestRuntime { node in
			let address = try await node.ipv4Address()
			let query = try DNSQuery(id: 0x1234, name: "www.example.com", type: .a)
			let reply = Self.reply(to: query, address: [192, 0, 2, 7])
			try await node.withTCPListener(at: .init(address: address, port: 4567)) { listener in
				let acceptor = listener.acceptor
				async let server: [String] = acceptor.withConnection { stream throws(NodeError) in
					let (head, body) = try await Self.readRequest(stream)
					#expect(body == query.bytes)
					try await stream.writeAll(
						Array(
							("HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n"
								+ "Content-Length: \(reply.count)\r\nConnection: close\r\n\r\n").utf8
						) + reply
					)
					try await stream.finishSending()
					return head
				}
				let exchange = NodeDNSExchange(node: node, tlsContext: nil)
				let resolver = DNSResolver(addr: .httpWireguard("http://100.64.0.1:4567/dns-query"))
				let response = try await exchange.exchange(query, with: resolver)
				#expect(try response.addresses(for: query).addresses == [IPAddressText("192.0.2.7").address])
				let head = try await server
				#expect(head.first == "POST /dns-query HTTP/1.1")
				#expect(head.contains("Host: 100.64.0.1:4567"))
				#expect(head.contains("Content-Type: application/dns-message"))
			}
		}
	}

	@Test(
		"A DoH error status or wrong content type is a resolver failure",
		arguments: [
			"HTTP/1.1 403 Forbidden\r\nContent-Type: application/dns-message\r\nContent-Length: 0\r\n\r\n",
			"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nno",
		]
	)
	func dohFailure(response: String) async throws {
		try await TailscaleNode.withLocalTestRuntime { node in
			let address = try await node.ipv4Address()
			let query = try DNSQuery(id: 1, name: "example.com", type: .a)
			try await node.withTCPListener(at: .init(address: address, port: 4568)) { listener in
				let acceptor = listener.acceptor
				async let server: Void = acceptor.withConnection { stream throws(NodeError) in
					_ = try await Self.readRequest(stream)
					try await stream.writeAll(Array(response.utf8))
					try await stream.finishSending()
				}
				let exchange = NodeDNSExchange(node: node, tlsContext: nil)
				let resolver = DNSResolver(addr: .httpWireguard("http://100.64.0.1:4568/dns-query"))
				await #expect(throws: NodeError.nameResolutionFailed) {
					try await exchange.exchange(query, with: resolver)
				}
				try await server
			}
		}
	}

	@Test("A numeric resolver answers over UDP; a truncated reply retries over TCP")
	func udpThenTCP() async throws {
		try await TailscaleNode.withLocalTestRuntime { node in
			let address = try await node.ipv4Address()
			let endpoint = SocketEndpoint(address: address, port: 53)
			let query = try DNSQuery(id: 0x0BAD, name: "big.example", type: .a)
			let full = Self.reply(to: query, address: [192, 0, 2, 53])
			var header = Array(full[..<12])
			header[2] |= 0x02
			header[5] = 0
			header[7] = 0
			let truncated = header
			let resolver = try DNSResolver(addr: .plaintext(SocketAddressText("100.64.0.1:53")))
			try await node.withTCPListener(at: endpoint) { listener in
				let acceptor = listener.acceptor
				try await node.withUDPSocket(at: endpoint) { socket async throws in
					// The client runs as the child: an async let that captures the
					// borrowed noncopyable socket crashes the Swift 6.4 SIL
					// ownership verifier ("Have operand with incompatible ownership").
					async let client = NodeDNSExchange(node: node, tlsContext: nil).exchange(query, with: resolver)
					let datagram = try await socket.receive()
					#expect(datagram.payload == query.bytes)
					try await socket.send(truncated, to: datagram.remote)
					try await acceptor.withConnection { stream throws(NodeError) in
						var received: [UInt8] = []
						while received.count < query.bytes.count + 2, let bytes = try await stream.receive() {
							received += bytes
						}
						#expect(received == [0, UInt8(query.bytes.count)] + query.bytes)
						try await stream.writeAll([UInt8(full.count >> 8), UInt8(full.count & 0xFF)] + full)
						try await stream.finishSending()
					}
					let response = try await client
					#expect(!response.truncated)
					#expect(try response.addresses(for: query).addresses == [IPAddressText("192.0.2.53").address])
				}
			}
		}
	}

	@Test("An https resolver uses its bootstrap addresses or an IP literal, never DNS")
	func bootstrap() throws {
		var resolver = DNSResolver(addr: .https("https://doh.example/dns-query"))
		let target = try #require(DoHTarget("https://doh.example/dns-query", secure: true))
		#expect(NodeDNSExchange.bootstrap(for: resolver, target: target).isEmpty)
		resolver.bootstrapResolution = try [IPAddressText("198.51.100.8")]
		#expect(try NodeDNSExchange.bootstrap(for: resolver, target: target) == [IPAddressText("198.51.100.8").address])
		let literal = try #require(DoHTarget("https://198.51.100.9/dns-query", secure: true))
		#expect(
			try NodeDNSExchange.bootstrap(for: DNSResolver(addr: .https(literal.url)), target: literal)
				== [IPAddressText("198.51.100.9").address]
		)
	}

	static func reply(to query: DNSQuery, address: [UInt8]) -> [UInt8] {
		var bytes: [UInt8] = [UInt8(query.id >> 8), UInt8(query.id & 0xFF), 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]
		bytes += query.name.split(separator: ".").flatMap { [UInt8($0.utf8.count)] + Array($0.utf8) } + [0]
		bytes += [0, UInt8(query.type.rawValue), 0, 1]
		bytes += [0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4] + address
		return bytes
	}

	/// The request head lines and its Content-Length body.
	static func readRequest(_ stream: borrowing TCPStream) async throws(NodeError) -> ([String], [UInt8]) {
		var buffer: [UInt8] = []
		while true {
			if let end = buffer.firstRange(of: Array("\r\n\r\n".utf8)) {
				let head = String(decoding: buffer[..<end.lowerBound], as: UTF8.self)
					.split(separator: "\r\n").map(String.init)
				let length =
					head.compactMap { line -> Int? in
						guard line.lowercased().hasPrefix("content-length:") else { return nil }
						return Int(line.dropFirst("content-length:".count).drop(while: \.isWhitespace))
					}.first ?? 0
				while buffer.count < end.upperBound + length, let bytes = try await stream.receive() { buffer += bytes }
				return (head, Array(buffer[end.upperBound..<(end.upperBound + length)]))
			}
			guard let bytes = try await stream.receive() else { return ([], []) }
			buffer += bytes
		}
	}
}
