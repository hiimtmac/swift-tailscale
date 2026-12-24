// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from tailscale.com v1.106.3 tsnet/dns_test.go and dns_split_test.go:
// names resolved through the node without an exit node, against a resolver on
// host loopback (reached over host sockets, as Go reaches it) or on this
// node's tailnet address (reached over tailnet sockets). Go's tests drive
// `LookupIP`; `resolve` is the dialer's resolution, which answers tailnet
// names before applying DNS policy, so the assertions that only `LookupIP`
// makes about MagicDNS (a trailing dot or MagicDNS off hiding a node name)
// are not ported.
@testable import Control
import DNS
import NIOCore
import NIOPosix
import Netstack
import Testing

@testable import Tailscale

@Suite("Split DNS without an exit node", .timeLimit(.minutes(1)))
struct NodeSplitDNSTests {
	@Test("TestLookupIPSearchSplitMagicDNS: search domains, split routes, MagicDNS and host fallback")
	func searchSplitMagicDNS() async throws {
		let upstream = UpstreamTable(["db.corp.example.com.": ["192.0.2.10", "2001:db8::10"]])
		try await FakeUpstreamDNS.with(upstream) { address in
			let snapshot = try Self.snapshot(
				magicDNS: true,
				searchDomains: ["corp.example.com"],
				routes: ["corp.example.com.": [address]]
			)
			let host = HostLookups(["localhost": try IPAddress("127.0.0.1")])
			try await TailscaleNode.withLocalTestRuntime(snapshot: snapshot) { node async throws in
				await node.useHostAddressLookup { await host.lookUp($0) }
				// Short node names use the MagicDNS suffix.
				#expect(try await Self.address(node, "peer1", family: .ipv4) == "100.64.0.1")
				// A short name uses the search domain's split route; IPv4 first.
				#expect(try await Self.address(node, "db") == "192.0.2.10")
				#expect(try await Self.address(node, "db", family: .ipv6) == "2001:db8::10")
				// Multi-label names are tried as absolute names first.
				#expect(try await Self.address(node, "db.corp.example.com") == "192.0.2.10")
				// An authoritative denial from the split upstream.
				await #expect(throws: NodeError.nameNotFound) {
					try await node.resolve("gone.corp.example.com", family: .ipv4)
				}
				// Names outside tailnet policy fall back to the host resolver,
				// under their own spelling.
				#expect(try await Self.address(node, "localhost") == "127.0.0.1")
				#expect(await host.names == ["localhost"])
				// The hostname dial plan: one address of each family, IPv6 first.
				let candidates = try await node.resolveCandidates("db", family: .any, bothFamilies: true)
				#expect(candidates.map(\.description) == ["2001:db8::10", "192.0.2.10"])
			}
			// Routed names were all answered by the upstream.
			#expect(await upstream.asked.contains("db.corp.example.com."))
			#expect(await upstream.asked.contains("localhost.corp.example.com."))
		}
	}

	@Test("TestLookupIPMagicDNSDisabled: search domains without a MagicDNS suffix")
	func magicDNSDisabled() async throws {
		let upstream = UpstreamTable(["db.corp.example.com.": ["192.0.2.10"]])
		try await FakeUpstreamDNS.with(upstream) { address in
			let snapshot = try Self.snapshot(
				magicDNS: false,
				searchDomains: ["corp.example.com"],
				routes: ["corp.example.com.": [address]]
			)
			try await TailscaleNode.withLocalTestRuntime(snapshot: snapshot) { node async throws in
				#expect(try await Self.address(node, "db") == "192.0.2.10")
				// Dials resolve short node names locally even with MagicDNS off.
				#expect(try await Self.address(node, "peer1", family: .ipv4) == "100.64.0.1")
			}
		}
	}

	@Test("TestLookupIPDialSplitDNS: a short name dials the tailnet address split DNS returns")
	func dialSplitDNS() async throws {
		let upstream = UpstreamTable(["db.corp.example.com.": ["100.64.0.1"]])
		try await FakeUpstreamDNS.with(upstream) { address in
			let snapshot = try Self.snapshot(
				magicDNS: true,
				searchDomains: ["corp.example.com"],
				routes: ["corp.example.com.": [address]]
			)
			try await TailscaleNode.withLocalTestRuntime(snapshot: snapshot) { node async throws in
				let local = try await node.ipv4Address()
				try await node.withTCPListener(at: SocketEndpoint(address: local, port: 8080)) { listener in
					let acceptor = listener.acceptor
					async let echoed: Void = acceptor.withConnection { stream throws(NodeError) in
						while let bytes = try await stream.receive() { try await stream.writeAll(bytes) }
						try await stream.finishSending()
					}
					let message = Array("hello over split dns".utf8)
					let received = try await node.withTCPConnection(to: "db", port: 8080, family: .ipv4) {
						stream throws(NodeError) -> [UInt8] in
						try await stream.writeAll(message)
						try await stream.finishSending()
						var received: [UInt8] = []
						while let bytes = try await stream.receive() { received += bytes }
						return received
					}
					#expect(received == message)
					try await echoed
				}
			}
		}
	}

	@Test("TestLookupIPConfigChange: each lookup uses the current search domains and routes")
	func configChange() async throws {
		let upstream = UpstreamTable([
			"db.corp1.example.com.": ["192.0.2.10"],
			"db.corp2.example.com.": ["192.0.2.20"],
		])
		try await FakeUpstreamDNS.with(upstream) { address in
			let first = try Self.snapshot(
				magicDNS: true,
				searchDomains: ["corp1.example.com"],
				routes: ["corp1.example.com.": [address]]
			)
			try await TailscaleNode.withLocalTestRuntime(snapshot: first) { node async throws in
				#expect(try await Self.address(node, "db") == "192.0.2.10")
				let second = try Self.snapshot(
					magicDNS: true,
					searchDomains: ["corp2.example.com"],
					routes: ["corp2.example.com.": [address]]
				)
				await node.receive(second, stack: UserspaceStack())
				#expect(try await Self.address(node, "db") == "192.0.2.20")
			}
		}
	}

	@Test("TestLookupIPOverrideGlobal: global resolvers answer every name MagicDNS does not")
	func overrideGlobal() async throws {
		let upstream = UpstreamTable(["example.com.": ["192.0.2.20"], "localhost.": ["192.0.2.21"]])
		try await FakeUpstreamDNS.with(upstream) { address in
			let snapshot = try Self.snapshot(magicDNS: true, resolvers: [address])
			let host = HostLookups(["localhost": try IPAddress("127.0.0.1")])
			try await TailscaleNode.withLocalTestRuntime(snapshot: snapshot) { node async throws in
				await node.useHostAddressLookup { await host.lookUp($0) }
				#expect(try await Self.address(node, "example.com") == "192.0.2.20")
				// Configured DNS answers override the host's entries.
				#expect(try await Self.address(node, "localhost", family: .ipv4) == "192.0.2.21")
				// MagicDNS answers take precedence over global resolvers.
				#expect(try await Self.address(node, "peer1", family: .ipv4) == "100.64.0.1")
				// Configured DNS denials disable host fallback.
				await upstream.set([:])
				await #expect(throws: NodeError.nameNotFound) { try await node.resolve("localhost", family: .ipv4) }
				#expect(await host.names.isEmpty)
			}
		}
	}

	@Test("TestLookupIPLiteral: IP literals bypass DNS")
	func literal() async throws {
		let snapshot = try Self.snapshot(magicDNS: true)
		let host = HostLookups()
		try await TailscaleNode.withLocalTestRuntime(snapshot: snapshot) { node async throws in
			await node.useHostAddressLookup { await host.lookUp($0) }
			#expect(try await Self.address(node, "192.0.2.1") == "192.0.2.1")
			#expect(try await Self.address(node, "2001:db8::1", family: .ipv6) == "2001:db8::1")
			await #expect(throws: NodeError.nameNotFound) { try await node.resolve("2001:db8::1", family: .ipv4) }
			#expect(await host.names.isEmpty)
		}
	}

	@Test("TestSplitDNSToTailnetResolverUDP: a resolver on a tailnet address is asked over tailnet UDP")
	func tailnetResolver() async throws {
		let snapshot = try Self.snapshot(magicDNS: true, routes: ["split.example.com.": ["100.64.0.1:53"]])
		try await TailscaleNode.withLocalTestRuntime(snapshot: snapshot) { node async throws in
			let endpoint = SocketEndpoint(address: try await node.ipv4Address(), port: 53)
			try await node.withUDPSocket(at: endpoint) { socket async throws in
				// The client runs as the child: an async let that captures the
				// borrowed noncopyable socket crashes the Swift 6.4 SIL ownership
				// verifier.
				async let answer = node.resolve("e2e.split.example.com", family: .ipv4)
				let datagram = try await socket.receive()
				let reply = try #require(UpstreamTable.reply(to: datagram.payload, addresses: ["100.101.102.103"]))
				try await socket.send(reply, to: datagram.remote)
				#expect(try await answer.address.description == "100.101.102.103")
			}
		}
	}

	@Test("TestRefusingUpstreamAnswersPromptly: a REFUSED host upstream with a silent TCP port fails at once")
	func refusingUpstream() async throws {
		let upstream = UpstreamTable([:], refuses: true)
		try await FakeUpstreamDNS.with(upstream, holdingTCP: true) { address in
			// No MagicDNS search domain, so the refused name is the last candidate.
			let snapshot = try Self.snapshot(magicDNS: false, resolvers: [address])
			try await TailscaleNode.withLocalTestRuntime(snapshot: snapshot) { node async throws in
				let clock = ContinuousClock()
				for _ in 0..<3 {
					let start = clock.now
					await #expect(throws: NodeError.nameResolutionFailed) {
						try await node.resolve("refused.example.com.", family: .ipv4)
					}
					// Go's rcode hold ends once every resolver has failed; a stall
					// would last until the ten-second query limit.
					#expect(clock.now - start < .seconds(5))
				}
			}
		}
	}

	@Test("A cancelled lookup ends alone while another proceeds")
	func cancellation() async throws {
		let upstream = UpstreamTable(["db.corp.example.com.": ["192.0.2.10"]], silent: ["slow.corp.example.com."])
		try await FakeUpstreamDNS.with(upstream) { address in
			let snapshot = try Self.snapshot(magicDNS: false, routes: ["corp.example.com.": [address]])
			try await TailscaleNode.withLocalTestRuntime(snapshot: snapshot) { node async throws in
				try await withThrowingTaskGroup(of: Void.self) { group in
					group.addTask {
						await #expect(throws: NodeError.cancelled) {
							try await node.resolve("slow.corp.example.com.", family: .ipv4)
						}
					}
					while await !upstream.asked.contains("slow.corp.example.com.") { await Task.yield() }
					#expect(try await Self.address(node, "db.corp.example.com.") == "192.0.2.10")
					group.cancelAll()
					try await group.waitForAll()
				}
			}
		}
	}

	@Test("Resolvers on tailnet node and accepted subnet route addresses use tailnet sockets; others host sockets")
	func socketChoice() async throws {
		try await TailscaleNode.withLocalTestRuntime { node async throws in
			// The default differs by platform: iOS accepts subnet routes, as in Go.
			try await node.updatePreferences { $0.acceptsSubnetRoutes = false }
			for (address, tailnet) in [
				("100.64.0.1", true), ("100.64.0.2", true), ("127.0.0.1", false), ("10.1.2.5", false),
			] {
				#expect(await node.reachesOverTailnet(try IPAddress(address)) == tailnet, "\(address)")
			}
			try await node.updatePreferences { $0.acceptsSubnetRoutes = true }
			#expect(await node.reachesOverTailnet(try IPAddress("10.1.2.5")))
			#expect(await !node.reachesOverTailnet(try IPAddress("192.0.2.1")))
		}
	}

	/// The first address `resolve` returns, as text.
	static func address(
		_ node: TailscaleNode,
		_ name: String,
		family: IPAddressFamily = .any
	) async throws -> String {
		try await node.resolve(name, family: family).address.description
	}

	/// The node test fixture with a DNS configuration.
	static func snapshot(
		magicDNS: Bool,
		searchDomains: [String] = [],
		routes: [String: [String]] = [:],
		resolvers: [String] = []
	) throws -> NetmapSnapshot {
		var snapshot = try NetmapSnapshot.nodeTestFixture()
		var dns = DNSConfig()
		dns.magicDNS = magicDNS
		dns.searchDomains = searchDomains
		dns.routes = try routes.mapValues { addresses in
			try addresses.map { try DNSResolver(addr: DNSResolverAddress($0)) }
		}
		dns.resolvers = try resolvers.map { try DNSResolver(addr: DNSResolverAddress($0)) }
		snapshot.dnsConfig = dns
		return snapshot
	}
}

/// Answers for tsnet's `fakeUpstreamDNS`: A and AAAA records by lowercase name
/// with a trailing dot, NXDOMAIN otherwise; or REFUSED for every query.
actor UpstreamTable {
	private var answers: [String: [String]]
	private let refuses: Bool
	/// Names that are never answered.
	private let silent: Set<String>
	private(set) var asked: [String] = []

	init(
		_ answers: [String: [String]],
		refuses: Bool = false,
		silent: Set<String> = []
	) {
		self.answers = answers
		self.refuses = refuses
		self.silent = silent
	}

	func set(_ answers: [String: [String]]) {
		self.answers = answers
	}

	/// The reply to `query`, or nil to stay silent.
	func respond(to query: [UInt8]) -> [UInt8]? {
		guard let (name, _) = Self.question(in: query) else { return nil }
		asked.append(name)
		if silent.contains(name) { return nil }
		return Self.reply(to: query, addresses: answers[name.lowercased()] ?? [], refused: refuses)
	}

	/// The question name, lowercased with a trailing dot, and its type.
	static func question(in query: [UInt8]) -> (String, UInt16)? {
		var index = 12
		var labels: [String] = []
		while index < query.count, query[index] != 0 {
			let length = Int(query[index])
			guard index + 1 + length <= query.count else { return nil }
			labels.append(String(decoding: query[(index + 1)..<(index + 1 + length)], as: UTF8.self))
			index += 1 + length
		}
		guard index + 5 <= query.count else { return nil }
		return (
			labels.joined(separator: ".").lowercased() + ".", UInt16(query[index + 1]) << 8 | UInt16(query[index + 2])
		)
	}

	/// A reply with those of `addresses` that match the queried type, or
	/// NXDOMAIN without any; REFUSED with `refused`.
	static func reply(to query: [UInt8], addresses: [String], refused: Bool = false) -> [UInt8]? {
		guard query.count >= 12, let (_, type) = question(in: query) else { return nil }
		var end = 12
		while query[end] != 0 { end += 1 + Int(query[end]) }
		end += 5
		let records: [[UInt8]] = addresses.compactMap { text in
			guard let address = try? IPAddress(text), address.isIPv4 == (type == 1), type == 1 || type == 28
			else { return nil }
			return (0..<address.byteCount).map { address[byte: $0] }
		}
		let rcode: UInt8 = refused ? 5 : records.isEmpty ? 3 : 0
		var bytes = [
			query[0], query[1], 0x80 | (query[2] & 0x01), 0x80 | rcode, 0, 1, 0, UInt8(records.count), 0, 0, 0, 0,
		]
		bytes += query[12..<end]
		for record in records {
			bytes +=
				[0xC0, 12, UInt8(type >> 8), UInt8(type & 0xFF), 0, 1, 0, 0, 0, 60, 0, UInt8(record.count)] + record
		}
		return bytes
	}
}

/// tsnet's `fakeUpstreamDNS` on host loopback UDP, optionally with
/// `listenRefusingUpstream`'s TCP port that accepts and never answers.
enum FakeUpstreamDNS {
	static func with(
		_ table: UpstreamTable,
		holdingTCP: Bool = false,
		body: (String) async throws -> Void
	) async throws {
		let channel = try await DatagramBootstrap(group: MultiThreadedEventLoopGroup.singleton)
			.bind(host: "127.0.0.1", port: 0) { channel in
				channel.eventLoop.makeCompletedFuture {
					try NIOAsyncChannel<AddressedEnvelope<ByteBuffer>, AddressedEnvelope<ByteBuffer>>(
						wrappingChannelSynchronously: channel
					)
				}
			}
		let port = try #require(channel.channel.localAddress?.port)
		let tcp: (any Channel)? =
			holdingTCP
			? try await ServerBootstrap(group: MultiThreadedEventLoopGroup.singleton)
				.bind(host: "127.0.0.1", port: port).get() : nil
		try await channel.executeThenClose { inbound, outbound in
			try await withThrowingTaskGroup(of: Void.self) { group in
				group.addTask {
					for try await envelope in inbound {
						guard let reply = await table.respond(to: Array(envelope.data.readableBytesView)) else {
							continue
						}
						try await outbound.write(
							AddressedEnvelope(remoteAddress: envelope.remoteAddress, data: ByteBuffer(bytes: reply))
						)
					}
				}
				defer { group.cancelAll() }
				try await body("127.0.0.1:\(port)")
			}
		}
		try await tcp?.close()
	}
}
