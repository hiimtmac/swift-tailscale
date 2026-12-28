// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// The node's forwarded-lookup transports over its own tailnet sockets, against
// servers on the loopback test runtime: DNS over HTTPS, and UDP and TCP raced
// as Go's forwarder sends a TCP-family query. The DNS framing and the race over
// resolvers are tested in DNSTests.
@testable import Control
import DNS
import Testing

@testable import Tailscale

@Suite("Forwarded DNS transports over tailnet sockets", .timeLimit(.minutes(1)))
struct ExitNodeDNSTransportTests {
	@Test(
		"A numeric resolver Go upgrades to DoH is asked over TLS without any https resolver configured",
		arguments: ["8.8.8.8", "2a07:a8c0::c3:a884"]
	)
	func upgradedResolverUsesTLS(resolver: String) async throws {
		let numeric = try IPAddressText(resolver)
		let base = try #require(PublicDoHProviders.endpoint(of: numeric.address)?.base)
		let server = IPAddress(try #require(PublicDoHProviders.addresses(ofBase: base).first))
		var snapshot = try NodeSplitDNSTests.snapshot(magicDNS: true, resolvers: [resolver])
		// The provider's first address is this node's, so its loopback stack serves it.
		snapshot.node!.addresses = [try IPPrefixText("\(server)/\(server.isIPv4 ? 32 : 128)")]
		try await TailscaleNode.withLocalTestRuntime(snapshot: snapshot) { node async throws in
			#expect(await node.dohContext == nil)
			try await node.withTCPListener(at: SocketEndpoint(address: server, port: 443)) { listener in
				try await withThrowingTaskGroup(of: Void.self) { group in
					group.addTask { _ = try? await node.resolve("www.example.com") }
					try await listener.acceptor.withConnection { stream throws(NodeError) in
						// A TLS handshake record.
						#expect(try await stream.receive()?.first == 22)
					}
					group.cancelAll()
				}
			}
		}
	}

	@Test("Private resolvers make no TLS context")
	func plaintextWithoutTLS() async throws {
		let upstream = UpstreamTable(["www.example.com.": ["192.0.2.7"]])
		try await FakeUpstreamDNS.with(upstream) { address in
			let snapshot = try NodeSplitDNSTests.snapshot(magicDNS: true, resolvers: [address])
			try await TailscaleNode.withLocalTestRuntime(snapshot: snapshot) { node async throws in
				#expect(try await node.resolve("www.example.com").address.description == "192.0.2.7")
				#expect(await node.dohContext == nil)
			}
		}
	}

	@Test("A query of a replaced policy opens no socket")
	func staleRevision() async throws {
		let upstream = UpstreamTable(["www.example.com.": ["192.0.2.7"]])
		try await FakeUpstreamDNS.with(upstream) { address in
			let snapshot = try NodeSplitDNSTests.snapshot(magicDNS: true, resolvers: [address])
			try await TailscaleNode.withLocalTestRuntime(snapshot: snapshot) { node async throws in
				let exchange = await NodeDNSExchange(node: node, revision: node.dnsRevision)
				let query = try DNSQuery(id: 7, name: "www.example.com", type: .a)
				let plain = try DNSResolver(addr: DNSResolverAddress(address))
				_ = try await exchange.exchange(query, with: plain)
				#expect(await upstream.asked.count == 1)
				await node.dnsPolicyChanged()
				for resolver in [plain, DNSResolver(addr: .httpWireguard("http://\(address)/dns-query"))] {
					await #expect(throws: NodeError.nameResolutionFailed) {
						try await exchange.exchange(query, with: resolver)
					}
				}
				#expect(await upstream.asked.count == 1)
			}
		}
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
				let exchange = NodeDNSExchange(node: node, revision: 0)
				let resolver = DNSResolver(addr: .httpWireguard("http://100.64.0.1:4567/dns-query"))
				let response = try await exchange.exchange(query, with: resolver).response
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
				let exchange = NodeDNSExchange(node: node, revision: 0)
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
					async let client = NodeDNSExchange(node: node, revision: 0).exchange(query, with: resolver)
						.response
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

	// Ported from tailscale.com v1.106.3 net/dns/resolver/forwarder_test.go for
	// the TCP-family queries tsnet's lookups make, which race UDP and TCP from
	// the start.

	@Test(
		"TestForwarderRcodeWithHungTCP: a UDP REFUSED or SERVFAIL is answered at once while TCP hangs",
		arguments: [UInt8(5), 2]
	)
	func rcodeWithHungTCP(rcode: UInt8) async throws {
		try await TailscaleNode.withLocalTestRuntime { node in
			let address = try await node.ipv4Address()
			let endpoint = SocketEndpoint(address: address, port: 53)
			let query = try DNSQuery(id: 0x05EF, name: "rcode.example", type: .a)
			let resolver = try DNSResolver(addr: .plaintext(SocketAddressText("100.64.0.1:53")))
			let (tcpQueried, queried) = AsyncStream<Void>.makeStream()
			try await node.withTCPListener(at: endpoint) { listener in
				let acceptor = listener.acceptor
				try await node.withUDPSocket(at: endpoint) { socket async throws in
					let clock = ContinuousClock()
					let start = clock.now
					async let client = NodeDNSExchange(node: node, revision: 0).exchange(query, with: resolver)
					// The TCP query arrives and is never answered.
					async let hung: Void = acceptor.withConnection { stream throws(NodeError) in
						#expect(try await Self.readTCPQuery(stream) == query.bytes)
						queried.finish()
						while try await stream.receive() != nil {}
					}
					let datagram = try await socket.receive()
					for await _ in tcpQueried {}
					try await socket.send(Self.reply(to: query, rcode: rcode), to: datagram.remote)
					guard case .rcode(let reply) = try await client else {
						Issue.record("expected a held SERVFAIL or REFUSED")
						return
					}
					#expect(reply.code == .failure(UInt16(rcode)))
					#expect(start.duration(to: clock.now) < NodeDNSExchange.tcpTimeout)
					// The client's close may end the connection with an error.
					try? await hung
				}
			}
		}
	}

	@Test("TestForwarderTCPFallbackTimeout: a silent UDP resolver is answered over TCP")
	func silentUDP() async throws {
		try await TailscaleNode.withLocalTestRuntime { node in
			let address = try await node.ipv4Address()
			let endpoint = SocketEndpoint(address: address, port: 53)
			let query = try DNSQuery(id: 0x0717, name: "tcp.example", type: .a)
			let full = Self.reply(to: query, address: [192, 0, 2, 54])
			let resolver = try DNSResolver(addr: .plaintext(SocketAddressText("100.64.0.1:53")))
			try await node.withTCPListener(at: endpoint) { listener in
				let acceptor = listener.acceptor
				try await node.withUDPSocket(at: endpoint) { socket async throws in
					async let client = NodeDNSExchange(node: node, revision: 0).exchange(query, with: resolver)
					async let server: Void = acceptor.withConnection { stream throws(NodeError) in
						#expect(try await Self.readTCPQuery(stream) == query.bytes)
						try await stream.writeAll([UInt8(full.count >> 8), UInt8(full.count & 0xFF)] + full)
						try await stream.finishSending()
					}
					// The UDP query arrives and is never answered.
					#expect(try await socket.receive().payload == query.bytes)
					guard case .answer(let reply) = try await client else {
						Issue.record("expected an answer")
						return
					}
					#expect(try reply.addresses(for: query).addresses == [IPAddressText("192.0.2.54").address])
					try await server
				}
			}
		}
	}

	@Test("A truncated UDP reply is the answer when the TCP query fails")
	func truncatedWithoutTCP() async throws {
		try await TailscaleNode.withLocalTestRuntime { node in
			let address = try await node.ipv4Address()
			let endpoint = SocketEndpoint(address: address, port: 53)
			let query = try DNSQuery(id: 0x0C1F, name: "big.example", type: .a)
			var reply = Self.reply(to: query, address: [192, 0, 2, 55])
			reply[2] |= 0x02
			let truncated = reply
			let resolver = try DNSResolver(addr: .plaintext(SocketAddressText("100.64.0.1:53")))
			try await node.withTCPListener(at: endpoint) { listener in
				let acceptor = listener.acceptor
				try await node.withUDPSocket(at: endpoint) { socket async throws in
					async let client = NodeDNSExchange(node: node, revision: 0).exchange(query, with: resolver)
					// TCP closes without a reply.
					async let server: Void = acceptor.withConnection { stream throws(NodeError) in
						#expect(try await Self.readTCPQuery(stream) == query.bytes)
						try await stream.finishSending()
					}
					let datagram = try await socket.receive()
					try await socket.send(truncated, to: datagram.remote)
					guard case .answer(let reply) = try await client else {
						Issue.record("expected the truncated reply as the answer")
						return
					}
					#expect(reply.truncated)
					#expect(try reply.addresses(for: query).addresses == [IPAddressText("192.0.2.55").address])
					try? await server
				}
			}
		}
	}

	@Test(
		"TestForwarderIgnoresStrayDatagrams",
		arguments: [
			"wrong-source-right-txid", "right-source-wrong-txid", "right-source-too-short",
			"wrong-source-right-txid-no-reply",
		]
	)
	func strayDatagrams(name: String) async throws {
		try await TailscaleNode.withLocalTestRuntime { node in
			let address = try await node.ipv4Address()
			let endpoint = SocketEndpoint(address: address, port: 53)
			let query = try DNSQuery(id: 0x1E5A, name: "stray-datagram.example.com", type: .a)
			let real = Self.reply(to: query, address: [127, 0, 0, 1])
			let spoofed = Self.reply(to: query, address: [127, 0, 0, 9])
			var wrongID = spoofed
			wrongID[1] &+= 1
			let badID = wrongID
			let resolver = try DNSResolver(addr: .plaintext(SocketAddressText("100.64.0.1:53")))
			let clock = NodeShutdownClock()
			// No TCP listener: only the UDP reply can answer.
			try await node.withUDPSocket(at: SocketEndpoint(address: address, port: 5353)) { spoofer async throws in
				let spoof = spoofer.sender
				try await node.withUDPSocket(at: endpoint) { socket async throws in
					let exchange = NodeDNSExchange(node: node, revision: 0)
					async let client = NodeTimers(clock: clock).withTimeout(.milliseconds(500)) {
						() async throws(NodeError) in try await exchange.exchange(query, with: resolver)
					}
					let datagram = try await socket.receive()
					#expect(datagram.payload == query.bytes)
					switch name {
					case "wrong-source-right-txid":
						try await spoof.send(spoofed, to: datagram.remote)
						try await socket.send(real, to: datagram.remote)
					case "right-source-wrong-txid":
						try await socket.send(badID, to: datagram.remote)
						try await socket.send(real, to: datagram.remote)
					case "right-source-too-short":
						try await socket.send(Array("not dns".utf8), to: datagram.remote)
						try await socket.send(real, to: datagram.remote)
					default:
						try await spoof.send(spoofed, to: datagram.remote)
						// The stack delivers in order: once this second datagram arrives,
						// the spoofed reply has reached the client's socket.
						try await spoof.send(spoofed, to: endpoint)
						#expect(try await socket.receive().payload == spoofed)
						await clock.waitForSleepers(1)
						await clock.advance(by: .milliseconds(500))
					}
					let result: Result<ResolverReply, any Error>
					do {
						result = try await .success(client)
					} catch {
						result = .failure(error)
					}
					if name.hasSuffix("no-reply") {
						#expect(throws: NodeError.timedOut) { try result.get() }
					} else {
						#expect(
							try result.get().response.addresses(for: query).addresses == [
								IPAddressText("127.0.0.1").address
							]
						)
					}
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

	static func reply(to query: DNSQuery, rcode: UInt8) -> [UInt8] {
		var bytes: [UInt8] = [UInt8(query.id >> 8), UInt8(query.id & 0xFF), 0x81, 0x80 | rcode, 0, 1, 0, 0, 0, 0, 0, 0]
		bytes += query.name.split(separator: ".").flatMap { [UInt8($0.utf8.count)] + Array($0.utf8) } + [0]
		bytes += [0, UInt8(query.type.rawValue), 0, 1]
		return bytes
	}

	/// One length-prefixed DNS query from a TCP stream.
	static func readTCPQuery(_ stream: borrowing TCPStream) async throws(NodeError) -> [UInt8] {
		var buffer: [UInt8] = []
		while buffer.count < 2 || buffer.count < Int(buffer[0]) << 8 | Int(buffer[1]) + 2 {
			guard let bytes = try await stream.receive() else { return [] }
			buffer += bytes
		}
		return Array(buffer[2...])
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
