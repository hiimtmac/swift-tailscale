// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

@testable import DataplaneNative
import DNS
import Netstack
import Synchronization
import Testing

@testable import Control
@testable import Tailscale

/// Public names while an exit node is selected: tailnet names stay local, the
/// resolver set follows Go's dnsConfigForNetmap, failures are typed, and an
/// answer from a previous selection is never returned.
@Suite("Public name resolution through an exit node", .timeLimit(.minutes(1)))
struct NodeExitNodeResolutionTests {
	@Test("Without a selection only numeric and tailnet names resolve, and nothing is forwarded")
	func off() async throws {
		let exchange = RecordingExchange()
		try await Self.withExit(nil, exchange: exchange) { node, _ async throws in
			#expect(try await node.resolve("peer2").address.description == "100.64.0.2")
			await #expect(throws: NodeError.nameNotFound) { try await node.resolve("www.example.com") }
			#expect(await exchange.queries.isEmpty)
		}
	}

	@Test("Public names go to the exit node's peer API; tailnet names never leave the node")
	func exitNodeDoH() async throws {
		let exchange = RecordingExchange()
		exchange.answer("www.example.com", .a, "192.0.2.80")
		try await Self.withExit("stable-2", exchange: exchange) { node, _ async throws in
			#expect(try await node.resolve("peer3").address.description == "100.64.0.3")
			// A tailnet name in a missing family is not forwarded either.
			var snapshot = try NetmapSnapshot.dohExitFixture()
			snapshot.peers[3]!.addresses = try [IPPrefixText("100.64.0.3/32")]
			await node.receive(snapshot, stack: UserspaceStack())
			await #expect(throws: NodeError.nameNotFound) { try await node.resolve("peer3", family: .ipv6) }
			await #expect(throws: NodeError.nameNotFound) { try await node.resolve("unknown.example.ts.net") }
			let answer = try await node.resolve("WWW.example.com.")
			#expect(answer.hostname == "WWW.example.com.")
			#expect(answer.address.description == "192.0.2.80")
			#expect(
				await exchange.queries == [
					Query(name: "www.example.com", type: .a, resolver: "http://100.64.0.2:4567/dns-query")
				]
			)
		}
	}

	@Test("Answers are cached for their TTL within one selection")
	func cache() async throws {
		let exchange = RecordingExchange()
		exchange.answer("cached.example", .a, "192.0.2.1", ttl: 600)
		exchange.answer("uncached.example", .a, "192.0.2.2", ttl: 0)
		try await Self.withExit("stable-2", exchange: exchange) { node, _ async throws in
			for _ in 0..<3 {
				_ = try await node.resolve("cached.example")
				_ = try await node.resolve("uncached.example")
			}
			#expect(
				await exchange.queries.map(\.name) == ["cached.example"]
					+ Array(repeating: "uncached.example", count: 3)
			)
		}
	}

	@Test("Families follow the request; .any falls back to AAAA without an A record")
	func families() async throws {
		let exchange = RecordingExchange()
		exchange.answer("dual.example", .a, "192.0.2.4")
		exchange.answer("dual.example", .aaaa, "2001:db8::4")
		exchange.answer("v6.example", .aaaa, "2001:db8::6")
		try await Self.withExit("stable-2", exchange: exchange) { node, _ async throws in
			#expect(try await node.resolve("dual.example", family: .ipv6).address.description == "2001:db8::4")
			#expect(try await node.resolve("dual.example").address.description == "192.0.2.4")
			#expect(try await node.resolve("v6.example").address.description == "2001:db8::6")
			await #expect(throws: NodeError.nameNotFound) { try await node.resolve("v6.example", family: .ipv4) }
		}
	}

	@Test("NXDOMAIN is nameNotFound; failed and refusing resolvers are nameResolutionFailed")
	func failures() async throws {
		let exchange = RecordingExchange()
		exchange.reply("missing.example", .nameError)
		exchange.reply("broken.example", .failure(2))
		try await Self.withExit("stable-2", exchange: exchange) { node, _ async throws in
			await #expect(throws: NodeError.nameNotFound) { try await node.resolve("missing.example") }
			await #expect(throws: NodeError.nameResolutionFailed) { try await node.resolve("broken.example") }
			// The fake has no answer: a transport failure.
			await #expect(throws: NodeError.nameResolutionFailed) { try await node.resolve("silent.example") }
		}
	}

	@Test("An unavailable exit node fails lookups with its reason; none without resolvers")
	func unavailable() async throws {
		let exchange = RecordingExchange()
		try await Self.withExit("missing", exchange: exchange) { node, _ async throws in
			await #expect(throws: NodeError.exitNodeUnavailable(.notInNetworkMap)) {
				try await node.resolve("www.example.com")
			}
		}
		// An exit node too old to resolve, with no control resolvers (EX3).
		var old = try NetmapSnapshot.dohExitFixture()
		old.peers[2]!.cap = CapabilityVersion(rawValue: 0)
		old.peers[2]!.hostInfo.services = []
		try await Self.withExit("stable-2", exchange: exchange, snapshot: old) { node, _ async throws in
			await #expect(throws: NodeError.nameResolutionFailed) { try await node.resolve("www.example.com") }
		}
		#expect(await exchange.queries.isEmpty)
	}

	@Test("A pending selection holds lookups until it applies")
	func pending() async throws {
		let exchange = RecordingExchange()
		exchange.answer("later.example", .a, "192.0.2.9")
		try await Self.withExit("stable-2", exchange: exchange, activate: false) { node, services async throws in
			try await withThrowingTaskGroup(of: Void.self) { group in
				group.addTask {
					let answer = try await node.resolve("later.example")
					#expect(answer.address.description == "192.0.2.9")
				}
				while await node.pendingExitNodeUpdateCount == 0 { await Task.yield() }
				#expect(await exchange.queries.isEmpty)
				await node.exitRouteChanged(
					ExitRouteState(stableID: "stable-2", ipv4: true, ipv6: true),
					from: services
				)
				try await group.waitForAll()
			}
		}
	}

	@Test("A lookup outstanding across a switch is answered by the new exit node")
	func switching() async throws {
		let exchange = RecordingExchange()
		exchange.answer("switch.example", .a, "192.0.2.1", resolver: "http://100.64.0.2:4567/dns-query")
		exchange.answer("switch.example", .a, "192.0.2.5", resolver: "http://100.64.0.5:4567/dns-query")
		exchange.hold("http://100.64.0.2:4567/dns-query")
		try await Self.withExit("stable-2", exchange: exchange) { node, services async throws in
			try await withThrowingTaskGroup(of: Void.self) { group in
				group.addTask {
					let answer = try await node.resolve("switch.example")
					#expect(answer.address.description == "192.0.2.5")
				}
				await exchange.waitForHeld()
				try await node.updatePreferences { $0.exitNodeID = "stable-5" }
				await node.exitRouteChanged(
					ExitRouteState(stableID: "stable-5", ipv4: true, ipv6: true),
					from: services
				)
				exchange.release()
				try await group.waitForAll()
			}
			#expect(await exchange.queries.map(\.resolver).last == "http://100.64.0.5:4567/dns-query")
		}
	}

	@Test("A well-known numeric resolver is asked over DoH first, as Go upgrades it")
	func dohUpgrade() async throws {
		let exchange = RecordingExchange()
		exchange.answer("up.example", .a, "192.0.2.11", resolver: "https://dns.google/dns-query")
		var snapshot = try NetmapSnapshot.dohExitFixture()
		// An exit node too old for DoH, with control's plain resolvers marked for it.
		snapshot.peers[2]!.cap = CapabilityVersion(rawValue: 0)
		snapshot.peers[2]!.hostInfo.services = []
		var google = try DNSResolver(addr: DNSResolverAddress("8.8.8.8"))
		google.useWithExitNode = true
		snapshot.dnsConfig!.resolvers = [google]
		try await Self.withExit("stable-2", exchange: exchange, snapshot: snapshot) { node, _ async throws in
			#expect(try await node.resolve("up.example").address.description == "192.0.2.11")
			// The DoH answer arrived first, so the plain query, 500 ms behind, never started.
			#expect(await exchange.queries.map(\.resolver) == ["https://dns.google/dns-query"])
		}
	}

	@Test("Resolvers race: a fast resolver answers while another is stuck")
	func racing() async throws {
		let exchange = RecordingExchange()
		exchange.answer("race.example", .a, "192.0.2.12", resolver: "10.0.0.2")
		exchange.hold("10.0.0.1")
		var snapshot = try NetmapSnapshot.dohExitFixture()
		snapshot.peers[2]!.cap = CapabilityVersion(rawValue: 0)
		snapshot.peers[2]!.hostInfo.services = []
		snapshot.dnsConfig!.resolvers = try [
			DNSResolver(addr: DNSResolverAddress("10.0.0.1")),
			DNSResolver(addr: DNSResolverAddress("10.0.0.2")),
		]
		try await Self.withExit("stable-2", exchange: exchange, snapshot: snapshot) { node, _ async throws in
			#expect(try await node.resolve("race.example").address.description == "192.0.2.12")
		}
		exchange.release()
	}

	static func withExit(
		_ id: String?,
		exchange: RecordingExchange,
		snapshot: NetmapSnapshot? = nil,
		activate: Bool = true,
		body: @Sendable (TailscaleNode, ExitFakeServices) async throws -> Void
	) async throws {
		var configuration = Tailscale::NodeConfiguration()
		configuration.preferences.exitNodeID = id
		let services = ExitFakeServices()
		let snapshot = try snapshot ?? NetmapSnapshot.dohExitFixture()
		try await ExitFakeServices.withNode(configuration, services: services, snapshot: snapshot) { node in
			await node.useDNSExchange(exchange)
			if activate, let id {
				await node.exitRouteChanged(ExitRouteState(stableID: id, ipv4: true, ipv6: true), from: services)
			}
			try await body(node, services)
		}
	}
}

struct Query: Equatable, Sendable {
	let name: String
	let type: DNSRecordType
	let resolver: String
}

/// Answers from a table, records every query, and can hold one resolver's
/// queries until released.
final class RecordingExchange: DNSExchange, Sendable {
	private let state = Mutex(State())

	private struct State {
		var replies: [String: (DNSResponse.Code, [String], UInt32)] = [:]
		var queries: [Query] = []
		var held: String?
		var waiting: [CheckedContinuation<Void, Never>] = []
		var heldSeen: [CheckedContinuation<Void, Never>] = []
		var heldCount = 0
	}

	var queries: [Query] { get async { state.withLock { $0.queries } } }

	func answer(_ name: String, _ type: DNSRecordType, _ address: String, ttl: UInt32 = 60, resolver: String? = nil) {
		let key = Self.key(name, type, resolver)
		state.withLock { $0.replies[key] = (.noError, [address], ttl) }
	}

	func reply(_ name: String, _ code: DNSResponse.Code) {
		state.withLock {
			$0.replies[Self.key(name, .a, nil)] = (code, [], 0)
			$0.replies[Self.key(name, .aaaa, nil)] = (code, [], 0)
		}
	}

	func hold(_ resolver: String) { state.withLock { $0.held = resolver } }

	func waitForHeld() async {
		await withCheckedContinuation { continuation in
			let ready = state.withLock { state in
				if state.heldCount > 0 { return true }
				state.heldSeen.append(continuation)
				return false
			}
			if ready { continuation.resume() }
		}
	}

	func release() {
		let waiting = state.withLock { state in
			state.held = nil
			return Swift.exchange(&state.waiting, with: [])
		}
		for continuation in waiting { continuation.resume() }
	}

	func exchange(_ query: DNSQuery, with resolver: DNSResolver) async throws(NodeError) -> DNSResponse {
		let address = resolver.addr.text
		let held = state.withLock { state in
			state.queries.append(Query(name: query.name, type: query.type, resolver: address))
			return state.held == address
		}
		if held {
			// Cancellation releases a held query, as a real resolver's socket does.
			await withTaskCancellationHandler {
				await withCheckedContinuation { continuation in
					let (seen, released) = state.withLock { state in
						state.heldCount += 1
						let seen = Swift.exchange(&state.heldSeen, with: [])
						guard state.held == address else { return (seen, true) }
						state.waiting.append(continuation)
						return (seen, false)
					}
					for waiter in seen { waiter.resume() }
					if released { continuation.resume() }
				}
			} onCancel: {
				self.release()
			}
			if Task.isCancelled { throw .cancelled }
		}
		let reply = state.withLock { state in
			let other: DNSRecordType = query.type == .a ? .aaaa : .a
			// A name with only the other record type exists: NOERROR, no answer.
			let exists = state.replies[Self.key(query.name, other, nil)].map { _ in
				(DNSResponse.Code.noError, [String](), UInt32(0))
			}
			return state.replies[Self.key(query.name, query.type, address)] ?? state.replies[
				Self.key(query.name, query.type, nil)
			] ?? exists
		}
		guard let (code, addresses, ttl) = reply else { throw .nameResolutionFailed }
		let records = addresses.compactMap { try? IPAddressText($0).address }.map {
			DNSResponse.Record(name: query.name, type: query.type.rawValue, ttl: ttl, address: $0, target: nil)
		}
		return DNSResponse(id: query.id, code: code, answers: records)
	}

	private static func key(_ name: String, _ type: DNSRecordType, _ resolver: String?) -> String {
		"\(type.rawValue) \(name) \(resolver ?? "*")"
	}
}

extension NetmapSnapshot {
	/// The exit-node fixture with DoH-capable exit peers 2 and 5 (capability
	/// version 26, peerapi4 on port 4567) and MagicDNS on.
	static func dohExitFixture() throws -> NetmapSnapshot {
		var snapshot = try exitNodeFixture()
		var service = Service()
		service.proto = .peerAPI4
		service.port = 4567
		for id in [Int64(2), 5] {
			snapshot.peers[id]!.cap = CapabilityVersion(rawValue: 26)
			snapshot.peers[id]!.hostInfo.services = [service]
		}
		var dns = DNSConfig()
		dns.magicDNS = true
		snapshot.dnsConfig = dns
		return snapshot
	}
}
