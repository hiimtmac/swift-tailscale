// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

@testable import DataplaneNative
import DNS
import Netstack
import Testing

@testable import Control
@testable import Tailscale

/// Public names while an exit node is selected: tailnet names stay local, the
/// resolver set follows Go's dnsConfigForNetmap, failures are typed, and an
/// answer from a previous selection is never returned.
@Suite("Public name resolution through an exit node", .timeLimit(.minutes(1)))
struct NodeExitNodeResolutionTests {
	@Test("Without a selection an unrouted name goes to the host resolver, and nothing is forwarded")
	func off() async throws {
		let exchange = RecordingExchange()
		let host = HostLookups()
		try await Self.withExit(nil, exchange: exchange) { node, _ async throws in
			await node.useHostAddressLookup { await host.lookUp($0) }
			#expect(try await node.resolve("peer2").address.description == "100.64.0.2")
			// The fixture has no DNS routes or resolvers. The search
			// candidate under the MagicDNS suffix is then answered locally.
			await #expect(throws: NodeError.nameNotFound) { try await node.resolve("www.example.com") }
			#expect(await exchange.queries.isEmpty)
			#expect(await host.names == ["www.example.com."])
		}
	}

	@Test("Public names go to the exit node's peer API; tailnet names never leave the node")
	func exitNodeDoH() async throws {
		let exchange = RecordingExchange()
		await exchange.answer("www.example.com", .a, "192.0.2.80")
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
			// A and AAAA are asked in parallel.
			#expect(
				await exchange.queries.sorted { $0.type.rawValue < $1.type.rawValue } == [
					Query(name: "www.example.com", type: .a, resolver: "http://100.64.0.2:4567/dns-query"),
					Query(name: "www.example.com", type: .aaaa, resolver: "http://100.64.0.2:4567/dns-query"),
				]
			)
		}
	}

	@Test("Answers are cached for their TTL within one selection")
	func cache() async throws {
		let exchange = RecordingExchange()
		await exchange.answer("cached.example", .a, "192.0.2.1", ttl: 600)
		await exchange.answer("uncached.example", .a, "192.0.2.2", ttl: 0)
		try await Self.withExit("stable-2", exchange: exchange) { node, _ async throws in
			for _ in 0..<3 {
				_ = try await node.resolve("cached.example", family: .ipv4)
				_ = try await node.resolve("uncached.example", family: .ipv4)
			}
			#expect(
				await exchange.queries.map(\.name) == ["cached.example"]
					+ Array(repeating: "uncached.example", count: 3)
			)
		}
	}

	@Test("A full answer cache drops expired answers, then the one that expires first")
	func cacheEviction() throws {
		let limit = TailscaleNode.publicAnswerCacheLimit
		let address = try IPAddress("192.0.2.1")
		let other = try IPAddress("192.0.2.2")
		var cache = PublicAnswerCache()
		func cached(_ index: Int, now: Duration) -> IPAddress? {
			cache.address(for: "\(index).example", type: .a, now: now)
		}
		for index in 0..<limit {
			cache.insert(address, for: "\(index).example", type: .a, ttl: UInt32(100 + index), now: .zero)
		}
		// Refreshing a name evicts nothing, and the record types are separate.
		cache.insert(other, for: "5.example", type: .a, ttl: 1000, now: .zero)
		#expect((0..<limit).allSatisfy { cached($0, now: .zero) == ($0 == 5 ? other : address) })
		#expect(cache.address(for: "5.example", type: .aaaa, now: .zero) == nil)
		cache.insert(address, for: "new.example", type: .a, ttl: 1000, now: .zero)
		#expect(cached(0, now: .zero) == nil)
		#expect((1..<limit).allSatisfy { cached($0, now: .zero) != nil })
		// Two answers have expired by now; both leave, so a second name also fits.
		for name in ["a.example", "b.example"] {
			cache.insert(address, for: name, type: .a, ttl: 1000, now: .seconds(102))
		}
		#expect((3..<limit).allSatisfy { cached($0, now: .seconds(102)) != nil })
	}

	@Test("Families follow the request; .any falls back to AAAA without an A record")
	func families() async throws {
		let exchange = RecordingExchange()
		await exchange.answer("dual.example", .a, "192.0.2.4")
		await exchange.answer("dual.example", .aaaa, "2001:db8::4")
		await exchange.answer("v6.example", .aaaa, "2001:db8::6")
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
		await exchange.reply("missing.example", .nameError)
		await exchange.reply("broken.example", .failure(2))
		// Without MagicDNS there is no search domain, so the failure of the
		// name itself is reported.
		var snapshot = try NetmapSnapshot.dohExitFixture()
		snapshot.dnsConfig!.magicDNS = false
		try await Self.withExit("stable-2", exchange: exchange, snapshot: snapshot) { node, _ async throws in
			await #expect(throws: NodeError.nameNotFound) { try await node.resolve("missing.example") }
			await #expect(throws: NodeError.nameResolutionFailed) { try await node.resolve("broken.example") }
			// The fake has no answer: a transport failure.
			await #expect(throws: NodeError.nameResolutionFailed) { try await node.resolve("silent.example") }
		}
		// With MagicDNS, the last search candidate, under the MagicDNS
		// suffix, is answered locally, and Go reports its denial.
		try await Self.withExit("stable-2", exchange: exchange) { node, _ async throws in
			await #expect(throws: NodeError.nameNotFound) { try await node.resolve("broken.example") }
			#expect(await !exchange.queries.contains { $0.name.hasSuffix(".ts.net") })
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
		old.dnsConfig!.magicDNS = false
		let host = HostLookups()
		try await Self.withExit("stable-2", exchange: exchange, snapshot: old) { node, _ async throws in
			await node.useHostAddressLookup { await host.lookUp($0) }
			await #expect(throws: NodeError.nameResolutionFailed) { try await node.resolve("www.example.com") }
		}
		#expect(await exchange.queries.isEmpty)
		#expect(await host.names.isEmpty)
	}

	@Test("A pending selection holds lookups until it applies")
	func pending() async throws {
		let exchange = RecordingExchange()
		await exchange.answer("later.example", .a, "192.0.2.9")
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
		await exchange.answer("switch.example", .a, "192.0.2.1", resolver: "http://100.64.0.2:4567/dns-query")
		await exchange.answer("switch.example", .a, "192.0.2.5", resolver: "http://100.64.0.5:4567/dns-query")
		await exchange.hold("http://100.64.0.2:4567/dns-query")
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
				await exchange.release()
				try await group.waitForAll()
			}
			#expect(await exchange.queries.map(\.resolver).last == "http://100.64.0.5:4567/dns-query")
		}
	}

	private static func select(
		_ id: String?,
		on node: TailscaleNode,
		services: ExitFakeServices
	) async throws {
		try await node.updatePreferences { $0.exitNodeID = id }
		guard let id else { return }
		await node.exitRouteChanged(ExitRouteState(stableID: id, ipv4: true, ipv6: true), from: services)
	}

	@Test("Leaving a selection and returning to it reuses no earlier answer", arguments: ["stable-5", nil])
	func returning(through other: String?) async throws {
		let exchange = RecordingExchange()
		await exchange.answer("cached.example", .a, "192.0.2.1", ttl: 600)
		try await Self.withExit("stable-2", exchange: exchange) { node, services async throws in
			_ = try await node.resolve("cached.example", family: .ipv4)
			// No lookup happens under the other selection.
			try await Self.select(other, on: node, services: services)
			try await Self.select("stable-2", on: node, services: services)
			_ = try await node.resolve("cached.example", family: .ipv4)
			#expect(await exchange.queries.count == 2)

			// The same round trip while a query is outstanding rejects its late answer.
			await exchange.answer("late.example", .a, "192.0.2.2", ttl: 600)
			await exchange.hold("http://100.64.0.2:4567/dns-query")
			try await withThrowingTaskGroup(of: Void.self) { group in
				group.addTask { _ = try await node.resolve("late.example", family: .ipv4) }
				await exchange.waitForHeld()
				try await Self.select(other, on: node, services: services)
				try await Self.select("stable-2", on: node, services: services)
				await exchange.release()
				try await group.waitForAll()
			}
			#expect(await exchange.queries.filter { $0.name == "late.example" }.count == 2)
		}
	}

	@Test("Selecting an exit node while the host resolver works discards its answer and asks it nothing more")
	func selectionDuringHostLookup() async throws {
		let exchange = RecordingExchange()
		await exchange.answer("www.example.com", .a, "192.0.2.80")
		let host = HostLookups(["www.example.com.": try IPAddress("198.51.100.1")])
		let gate = NodeShutdownGate()
		try await Self.withExit(nil, exchange: exchange) { node, services async throws in
			await node.useHostAddressLookup {
				await gate.wait()
				return await host.lookUp($0)
			}
			try await withThrowingTaskGroup(of: Void.self) { group in
				group.addTask {
					let answer = try await node.resolve("www.example.com")
					#expect(answer.address.description == "192.0.2.80")
				}
				while await gate.waitingCount == 0 { await Task.yield() }
				try await Self.select("stable-2", on: node, services: services)
				await gate.open()
				try await group.waitForAll()
			}
			#expect(await host.names == ["www.example.com."])
		}
	}

	@Test("Selecting an exit node during a split query keeps the next candidate from the host resolver")
	func selectionBeforeHostLookup() async throws {
		let exchange = RecordingExchange()
		await exchange.answer("printer", .a, "192.0.2.81", resolver: "http://100.64.0.2:4567/dns-query")
		await exchange.reply("printer.corp.example", .nameError)
		await exchange.hold("10.0.0.1")
		var snapshot = try NetmapSnapshot.dohExitFixture()
		snapshot.dnsConfig!.searchDomains = ["corp.example"]
		snapshot.dnsConfig!.routes = try ["corp.example.": [DNSResolver(addr: DNSResolverAddress("10.0.0.1"))]]
		let host = HostLookups(["printer": try IPAddress("198.51.100.1")])
		try await Self.withExit(nil, exchange: exchange, snapshot: snapshot) { node, services async throws in
			await node.useHostAddressLookup { await host.lookUp($0) }
			try await withThrowingTaskGroup(of: Void.self) { group in
				group.addTask {
					let answer = try await node.resolve("printer")
					#expect(answer.address.description == "192.0.2.81")
				}
				await exchange.waitForHeld()
				try await Self.select("stable-2", on: node, services: services)
				await exchange.release()
				try await group.waitForAll()
			}
			#expect(await host.names.isEmpty)
		}
	}

	@Test("An attempt that starts after its policy was replaced asks nobody, whichever way the selection changed")
	func attemptAfterSelection() async throws {
		let exchange = RecordingExchange()
		await exchange.answer("www.example.com", .a, "192.0.2.80")
		let host = HostLookups(["www.example.com.": try IPAddress("198.51.100.1")])
		try await Self.withExit(nil, exchange: exchange) { node, services async throws in
			await node.useHostAddressLookup { await host.lookUp($0) }
			for selection in ["stable-2", nil] {
				let revision = await node.dnsRevision
				try await Self.select(selection, on: node, services: services)
				#expect(
					try await node.resolveName("www.example.com", family: .any, all: false, revision: revision) == nil
				)
			}
			#expect(await host.names.isEmpty)
			#expect(await exchange.queries.isEmpty)
		}
	}

	@Test(
		"A lookup restarted by a map that adds the name as a peer is answered by the tailnet",
		arguments: [IPAddressFamily.any, .ipv6]
	)
	func peerAddedDuringLookup(family: IPAddressFamily) async throws {
		let exchange = RecordingExchange()
		await exchange.answer("printer", .a, "192.0.2.81")
		await exchange.answer("printer", .aaaa, "2001:db8::81")
		await exchange.hold("10.0.0.1")
		var snapshot = try NetmapSnapshot.dohExitFixture()
		snapshot.dnsConfig!.resolvers = try [DNSResolver(addr: DNSResolverAddress("10.0.0.1"))]
		var replacement = snapshot
		replacement.dnsConfig!.resolvers = try [DNSResolver(addr: DNSResolverAddress("10.0.0.2"))]
		replacement.peers[3]!.name = "printer.example.ts.net."
		replacement.peers[3]!.addresses = try [IPPrefixText("100.64.0.3/32")]
		let replaced = replacement
		try await Self.withExit(nil, exchange: exchange, snapshot: snapshot) { node, _ async throws in
			try await withThrowingTaskGroup(of: Void.self) { group in
				group.addTask {
					if family == .ipv6 {
						// The peer lacks the family, and its name is still not sent out.
						await #expect(throws: NodeError.nameNotFound) {
							try await node.resolve("printer", family: family)
						}
					} else {
						let answer = try await node.resolve("printer", family: family)
						#expect(answer.address.description == "100.64.0.3")
					}
				}
				await exchange.waitForHeld()
				await node.receive(replaced, stack: UserspaceStack())
				try await group.waitForAll()
			}
			#expect(await exchange.queries.allSatisfy { $0.resolver == "10.0.0.1" })
		}
	}

	@Test("Clearing the selection during a lookup answers it under the tailnet's ordinary policy")
	func clearingDuringLookup() async throws {
		let exchange = RecordingExchange()
		await exchange.answer("www.example.com", .a, "192.0.2.80")
		await exchange.hold("http://100.64.0.2:4567/dns-query")
		let host = HostLookups(["www.example.com.": try IPAddress("198.51.100.1")])
		try await Self.withExit("stable-2", exchange: exchange) { node, services async throws in
			await node.useHostAddressLookup { await host.lookUp($0) }
			try await withThrowingTaskGroup(of: Void.self) { group in
				group.addTask {
					let answer = try await node.resolve("www.example.com")
					#expect(answer.address.description == "198.51.100.1")
				}
				await exchange.waitForHeld()
				try await Self.select(nil, on: node, services: services)
				await exchange.release()
				try await group.waitForAll()
			}
		}
	}

	@Test("Logout and new resolvers drop cached answers; an unrelated map change keeps them")
	func invalidation() async throws {
		let exchange = RecordingExchange()
		await exchange.answer("cached.example", .a, "192.0.2.1", ttl: 600)
		try await Self.withExit("stable-2", exchange: exchange) { node, _ async throws in
			_ = try await node.resolve("cached.example", family: .ipv4)
			var snapshot = try NetmapSnapshot.dohExitFixture()
			snapshot.peers[3]!.online = false
			await node.receive(snapshot, stack: UserspaceStack())
			_ = try await node.resolve("cached.example", family: .ipv4)
			#expect(await exchange.queries.count == 1)
			snapshot.peers[2]!.hostInfo.services?[0].port = 4568
			await node.receive(snapshot, stack: UserspaceStack())
			_ = try await node.resolve("cached.example", family: .ipv4)
			#expect(await exchange.queries.last?.resolver == "http://100.64.0.2:4568/dns-query")
			#expect(await exchange.queries.count == 2)
			// The changed policy is installed as compared, not compiled again later.
			#expect(await node.dnsPolicy != nil)
			// Going back to the first policy does not bring its answers back.
			snapshot.peers[2]!.hostInfo.services?[0].port = 4567
			await node.receive(snapshot, stack: UserspaceStack())
			_ = try await node.resolve("cached.example", family: .ipv4)
			#expect(await exchange.queries.count == 3)
			await node.forgetLogin()
			#expect(await node.publicAnswers.isEmpty)
			#expect(await node.dnsPolicy == nil)
		}
	}

	@Test("Cancelling the last pending host lookup reports cancelled, not a missing name")
	func cancelledHostLookup() async throws {
		let exchange = RecordingExchange()
		let (waiting, waits) = AsyncStream<Void>.makeStream()
		try await Self.withExit(nil, exchange: exchange) { node, _ async throws in
			await node.useHostAddressLookup { _ in
				waits.yield()
				// Like HostDNS, a cancelled lookup has no address.
				try? await Task.sleep(for: .seconds(3600))
				return nil
			}
			await withTaskGroup(of: Void.self) { group in
				group.addTask {
					await #expect(throws: NodeError.cancelled) { try await node.resolve("www.example.com.") }
				}
				for await _ in waiting { break }
				group.cancelAll()
			}
		}
	}

	@Test("A well-known numeric resolver is asked over DoH first, as Go upgrades it")
	func dohUpgrade() async throws {
		let exchange = RecordingExchange()
		await exchange.answer("up.example", .a, "192.0.2.11", resolver: "https://dns.google/dns-query")
		var snapshot = try NetmapSnapshot.dohExitFixture()
		// An exit node too old for DoH, with control's plain resolvers marked for it.
		snapshot.peers[2]!.cap = CapabilityVersion(rawValue: 0)
		snapshot.peers[2]!.hostInfo.services = []
		var google = try DNSResolver(addr: DNSResolverAddress("8.8.8.8"))
		google.useWithExitNode = true
		snapshot.dnsConfig!.resolvers = [google]
		try await Self.withExit("stable-2", exchange: exchange, snapshot: snapshot) { node, _ async throws in
			#expect(try await node.resolve("up.example", family: .ipv4).address.description == "192.0.2.11")
			// The DoH answer arrived first, so the plain query, 500 ms behind, never started.
			#expect(await exchange.queries.map(\.resolver) == ["https://dns.google/dns-query"])
		}
	}

	enum PolicyChange: CaseIterable {
		case exitNode, logout, resolvers
	}

	@Test(
		"A policy change stops a stuck lookup at once, and the old policy's backup resolver is never asked",
		arguments: PolicyChange.allCases
	)
	func changeBeforeBackup(change: PolicyChange) async throws {
		let exchange = RecordingExchange()
		await exchange.answer("www.example.com", .a, "192.0.2.80")
		await exchange.hold("https://dns.google/dns-query")
		let clock = NodeShutdownClock()
		var snapshot = try NetmapSnapshot.dohExitFixture()
		snapshot.dnsConfig!.resolvers = try [DNSResolver(addr: DNSResolverAddress("8.8.8.8"))]
		var replacement = snapshot
		replacement.dnsConfig!.resolvers = try [DNSResolver(addr: DNSResolverAddress("10.0.0.1"))]
		let replaced = replacement
		try await Self.withExit(nil, exchange: exchange, snapshot: snapshot) { node, services async throws in
			await node.useTimers(NodeTimers(clock: clock))
			try await withThrowingTaskGroup(of: Void.self) { group in
				group.addTask {
					if change == .logout {
						await #expect(throws: NodeError.nameNotFound) {
							try await node.resolve("www.example.com.", family: .ipv4)
						}
					} else {
						let answer = try await node.resolve("www.example.com.", family: .ipv4)
						#expect(answer.address.description == "192.0.2.80")
					}
				}
				await exchange.waitForHeld()
				// The backup's 500 ms head start and the query's time limit.
				await clock.waitForSleepers(2)
				switch change {
				case .exitNode: try await Self.select("stable-2", on: node, services: services)
				case .logout: await node.forgetLogin()
				case .resolvers: await node.receive(replaced, stack: UserspaceStack())
				}
				// The held resolver is never released and time stands still.
				try await group.waitForAll()
			}
			await clock.advance(by: .seconds(1))
			let asked = await exchange.queries.map(\.resolver)
			let next: [String] =
				switch change {
				case .exitNode: ["http://100.64.0.2:4567/dns-query"]
				case .logout: []
				case .resolvers: ["10.0.0.1"]
				}
			#expect(asked == ["https://dns.google/dns-query"] + next)
			#expect(await node.dnsWaiters.isEmpty)
		}
	}

	@Test("Resolvers race: a fast resolver answers while another is stuck")
	func racing() async throws {
		let exchange = RecordingExchange()
		await exchange.answer("race.example", .a, "192.0.2.12", resolver: "10.0.0.2")
		await exchange.hold("10.0.0.1")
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
		await exchange.release()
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

extension TailscaleNode {
	fileprivate func useTimers(_ timers: NodeTimers) { self.timers = timers }
}

/// Records the names given to the host resolver, which finds none.
actor HostLookups {
	private(set) var names: [String] = []
	private let answers: [String: IPAddress]

	init(_ answers: [String: IPAddress] = [:]) {
		self.answers = answers
	}

	func lookUp(_ name: String) -> IPAddress? {
		names.append(name)
		return answers[name]
	}
}

struct Query: Equatable, Sendable {
	let name: String
	let type: DNSRecordType
	let resolver: String
}

/// Answers from a table, records every query, and can hold one resolver's
/// queries until released.
///
/// An actor rather than a `Mutex`: concurrent queries and a cancelled held query
/// contend for this state, and ThreadSanitizer on Linux cannot see a contended
/// `Mutex` handoff (RuntimeSupport's "Mutex contention diagnostic"), so the
/// locked form reported races in correct code.
actor RecordingExchange: DNSExchange {
	private var replies: [String: (DNSResponse.Code, [String], UInt32)] = [:]
	private(set) var queries: [Query] = []
	private var held: String?
	private var releases: [AsyncStream<Void>.Continuation] = []
	private var heldSeen: [CheckedContinuation<Void, Never>] = []
	private var heldCount = 0

	func answer(_ name: String, _ type: DNSRecordType, _ address: String, ttl: UInt32 = 60, resolver: String? = nil) {
		replies[Self.key(name, type, resolver)] = (.noError, [address], ttl)
	}

	func reply(_ name: String, _ code: DNSResponse.Code) {
		replies[Self.key(name, .a, nil)] = (code, [], 0)
		replies[Self.key(name, .aaaa, nil)] = (code, [], 0)
	}

	func hold(_ resolver: String) { held = resolver }

	func waitForHeld() async {
		guard heldCount == 0 else { return }
		await withCheckedContinuation { heldSeen.append($0) }
	}

	func release() {
		held = nil
		for release in Swift.exchange(&releases, with: []) { release.finish() }
	}

	func exchange(_ query: DNSQuery, with resolver: DNSResolver) async throws(NodeError) -> ResolverReply {
		let address = resolver.addr.text
		queries.append(Query(name: query.name, type: query.type, resolver: address))
		if held == address {
			let (released, release) = AsyncStream<Void>.makeStream()
			releases.append(release)
			heldCount += 1
			for waiter in Swift.exchange(&heldSeen, with: []) { waiter.resume() }
			// Cancellation ends the wait, as a real resolver's socket closes.
			for await _ in released {}
			if Task.isCancelled { throw .cancelled }
		}
		let other: DNSRecordType = query.type == .a ? .aaaa : .a
		// A name with only the other record type exists: NOERROR, no answer.
		let exists = replies[Self.key(query.name, other, nil)].map { _ in
			(DNSResponse.Code.noError, [String](), UInt32(0))
		}
		let reply =
			replies[Self.key(query.name, query.type, address)] ?? replies[Self.key(query.name, query.type, nil)]
			?? exists
		guard let (code, addresses, ttl) = reply else { throw .nameResolutionFailed }
		let records = addresses.compactMap { try? IPAddressText($0).address }.map {
			DNSResponse.Record(name: query.name, type: query.type.rawValue, ttl: ttl, address: $0, target: nil)
		}
		// Classified as a numeric resolver's UDP or TCP reply.
		return ResolverReply(classifying: DNSResponse(id: query.id, code: code, answers: records))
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
