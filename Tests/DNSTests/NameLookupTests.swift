// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from tailscale.com v1.106.3 tsnet/dns_lookup_test.go:
// TestSearchCandidates, TestSearchDomainsFromNetmap, TestParseResponse,
// TestDNSResolverFakeQuery (without its literals case: the node answers IP
// literals before a lookup starts), TestDNSResolverRoutedErrorNoHostFallback,
// TestDNSResolverErrorClassification and TestHostFallbackName. Names are
// compared without Go's trailing dot.
import BART
import DNS
import Testing

@testable import Control

@Suite("tsnet dns_lookup")
struct NameLookupTests {
	static let search = ["tail-scale.ts.net", "corp.example.com"]

	@Test(
		"TestSearchCandidates",
		arguments: [
			("single_label", "foo", ["foo.tail-scale.ts.net", "foo.corp.example.com", "foo"]),
			("single_label_absolute", "foo.", ["foo"]),
			("multi_label", "db.corp", ["db.corp", "db.corp.tail-scale.ts.net", "db.corp.corp.example.com"]),
			(
				"fully_qualified", "db.corp.example.com",
				[
					"db.corp.example.com", "db.corp.example.com.tail-scale.ts.net",
					"db.corp.example.com.corp.example.com",
				]
			),
			("no_search_domains", "foo", ["foo"]),
			("empty", "", nil),
			("invalid", "bad name", nil),
		] as [(String, String, [String]?)]
	)
	func searchCandidates(name: String, host: String, expected: [String]?) {
		let search = name == "no_search_domains" ? [] : Self.search
		#expect(NameLookup.searchCandidates(host, searchDomains: search) == expected, "\(name)")
	}

	@Test("TestSearchDomainsFromNetmap")
	func searchDomainsFromNetmap() {
		func snapshot(magicDNS: Bool, domains: [String]) -> NetmapSnapshot {
			var snapshot = NetmapSnapshot()
			var node = Control::Node()
			node.name = "host.tail-scale.ts.net."
			snapshot.node = node
			var dns = DNSConfig()
			dns.magicDNS = magicDNS
			dns.searchDomains = domains
			snapshot.dnsConfig = dns
			return snapshot
		}
		#expect(NameLookup.searchDomains(in: nil).isEmpty)
		// magicdns_on_includes_suffix
		#expect(
			NameLookup.searchDomains(in: snapshot(magicDNS: true, domains: ["tail-scale.ts.net", "corp.example.com"]))
				== ["tail-scale.ts.net", "corp.example.com"]
		)
		// magicdns_on_omits_suffix
		#expect(
			NameLookup.searchDomains(in: snapshot(magicDNS: true, domains: ["corp.example.com"]))
				== ["corp.example.com", "tail-scale.ts.net"]
		)
		// magicdns_off_suffix_not_added
		#expect(
			NameLookup.searchDomains(in: snapshot(magicDNS: false, domains: ["corp.example.com"])) == [
				"corp.example.com"
			]
		)
		// dedupes_and_lowercases
		#expect(
			NameLookup.searchDomains(
				in: snapshot(magicDNS: true, domains: ["Corp.Example.COM", "corp.example.com", "."])
			) == ["corp.example.com", "tail-scale.ts.net"]
		)
	}

	// MARK: TestParseResponse

	@Test("TestParseResponse: answers, no_data, nxdomain, servfail, refused, truncated")
	func parseResponse() throws {
		let query = try DNSQuery(id: 42, name: "foo.example.com", type: .a)
		let a = Self.answer("foo.example.com", type: 1, rdata: [192, 0, 2, 1])
		#expect(try Self.classify(Self.reply(to: query, answers: [a]), query) == .addresses([.v4([192, 0, 2, 1])]))
		#expect(try Self.classify(Self.reply(to: query), query) == .notFound)
		#expect(try Self.classify(Self.reply(to: query, rcode: 3), query) == .notFound)
		#expect(try Self.classify(Self.reply(to: query, rcode: 2), query) == .serverFailure)
		#expect(try Self.classify(Self.reply(to: query, rcode: 5), query) == .serverFailure)
		#expect(try Self.classify(Self.reply(to: query, truncated: true, answers: [a]), query) == .failure)
	}

	@Test("TestParseResponse: garbage and wrong_question_name are refused")
	func parseResponseRefused() throws {
		let query = try DNSQuery(id: 42, name: "foo.example.com", type: .a)
		#expect(throws: DNSMessageError.self) { try DNSResponse(Array("not a dns response".utf8), answering: query) }
		let other = try DNSQuery(id: 42, name: "other.example.com", type: .a)
		let a = Self.answer("foo.example.com", type: 1, rdata: [192, 0, 2, 1])
		#expect(throws: DNSMessageError.self) { try DNSResponse(Self.reply(to: other, answers: [a]), answering: query) }
	}

	@Test("TestParseResponse: ptr_ignored, wrong_record_type_ignored and mapped AAAA")
	func parseResponseIgnored() throws {
		let query = try DNSQuery(id: 42, name: "foo.example.com", type: .a)
		let ptr = Self.answer("foo.example.com", type: 12, rdata: [3] + Array("foo".utf8) + [0])
		#expect(try Self.classify(Self.reply(to: query, answers: [ptr]), query) == .notFound)
		let aaaa = try DNSQuery(id: 42, name: "foo.example.com", type: .aaaa)
		let a = Self.answer("foo.example.com", type: 1, rdata: [192, 0, 2, 1])
		#expect(try Self.classify(Self.reply(to: aaaa, answers: [a]), aaaa) == .notFound)
		// Go skips an IPv4 address mapped into an AAAA record.
		let mapped = Self.answer(
			"foo.example.com",
			type: 28,
			rdata: Array(repeating: 0, count: 10) + [0xFF, 0xFF, 192, 0, 2, 1]
		)
		#expect(try Self.classify(Self.reply(to: aaaa, answers: [mapped]), aaaa) == .notFound)
	}

	// MARK: TestDNSResolverFakeQuery

	@Test("TestDNSResolverFakeQuery search_iterates_past_no_data")
	func searchIteratesPastNoData() async throws {
		let answers: [String: Fake] = ["foo.corp.example.com": .addresses(["192.0.2.1"])]
		let addresses = try await Self.lookUp(
			"foo",
			families: .ipv4,
			routed: "corp.example.com",
			answers,
			search: Self.search
		)
		#expect(addresses == [.v4([192, 0, 2, 1])])
	}

	@Test("TestDNSResolverFakeQuery routed_servfail_stands")
	func routedServfailStands() async {
		let answers: [String: Fake] = ["db.corp.example.com": .serverFailure]
		await #expect(throws: NameLookupError<Failure>.serverFailure) {
			try await Self.lookUp("db.corp.example.com", families: .ipv4, routed: "corp.example.com", answers)
		}
	}

	@Test("TestDNSResolverFakeQuery not_found")
	func notFound() async {
		let answers: [String: Fake] = ["db.corp.example.com": .notFound]
		await #expect(throws: NameLookupError<Failure>.notFound) {
			try await Self.lookUp(
				"db.corp.example.com",
				families: .ipv4,
				routed: "corp.example.com",
				answers,
				search: Self.search
			)
		}
	}

	@Test("TestDNSResolverRoutedErrorNoHostFallback: a routed query error is returned, never the host's answer")
	func routedErrorNoHostFallback() async {
		let hostAsked = HostRecorder()
		await #expect(throws: NameLookupError<Failure>.failed(.unreachable)) {
			try await Self.run(
				"db.corp.example.com.",
				families: .ipv4,
				searchDomains: [],
				query: { _, _ in (.failure(.unreachable), routed: true) },
				hostLookup: { name, _ in
					await hostAsked.record(name)
					return .addresses([.v4([192, 0, 2, 99])])
				}
			)
		}
		#expect(await hostAsked.names.isEmpty)
	}

	@Test("An unrouted name whose every query fails falls back to the host, once per candidate")
	func unroutedHostFallback() async throws {
		let hostAsked = HostRecorder()
		let addresses = try await Self.run(
			"db",
			families: .both,
			searchDomains: ["corp.example.com"],
			query: { _, type in (type == .a ? .serverFailure : .failure(.unreachable), routed: false) },
			hostLookup: { name, families in
				await hostAsked.record(name)
				#expect(families == .both)
				return name == "db" ? .addresses([.v4([192, 0, 2, 7])]) : .notFound
			}
		)
		#expect(addresses == [.v4([192, 0, 2, 7])])
		// The qualified candidate is absolute; the bare label keeps its form.
		#expect(await hostAsked.names == ["db.corp.example.com.", "db"])
		// A notFound reply for one family rules the host out.
		await #expect(throws: NameLookupError<Failure>.notFound) {
			try await Self.run(
				"x.example",
				families: .both,
				searchDomains: [],
				query: { _, type in (type == .a ? .notFound : .notFound, routed: false) },
				hostLookup: { _, _ in .addresses([.v4([192, 0, 2, 8])]) }
			)
		}
		// Without a host resolver (the browser), the failure stands.
		await #expect(throws: NameLookupError<Failure>.serverFailure) {
			try await Self.run(
				"x.example",
				families: .ipv4,
				searchDomains: [],
				query: { _, _ in (.serverFailure, routed: false) },
				hostLookup: nil
			)
		}
	}

	@Test("TestDNSResolverErrorClassification canceled_not_timeout, deadline_is_timeout, mixed_family_keeps_error")
	func errorClassification() async {
		for failure in [Failure.canceled, .deadline] {
			await #expect(throws: NameLookupError<Failure>.failed(failure)) {
				try await Self.run(
					"db.corp.example.com",
					families: .ipv4,
					searchDomains: [],
					query: { _, _ in (.failure(failure), routed: true) },
					hostLookup: nil
				)
			}
		}
		// The AAAA query's deadline error takes precedence over the A query's NXDOMAIN.
		await #expect(throws: NameLookupError<Failure>.failed(.deadline)) {
			try await Self.run(
				"db.corp.example.com",
				families: .both,
				searchDomains: [],
				query: { _, type in (type == .aaaa ? .failure(.deadline) : .notFound, routed: true) },
				hostLookup: nil
			)
		}
	}

	@Test("A cancelled caller stops before the next candidate")
	func cancellation() async {
		let (entered, enter) = AsyncStream<Void>.makeStream()
		let (never, _) = AsyncStream<Void>.makeStream()
		let result = await withTaskGroup(of: NameLookupError<Failure>?.self) { group in
			group.addTask {
				do throws(NameLookupError<Failure>) {
					_ = try await Self.run(
						"db",
						families: .ipv4,
						searchDomains: Self.search,
						query: { _, _ in
							enter.yield()
							// Waits until the caller is cancelled.
							for await _ in never {}
							return (.notFound, routed: true)
						},
						hostLookup: nil
					)
					return nil
				} catch {
					return error
				}
			}
			for await _ in entered { break }
			group.cancelAll()
			return await group.next() ?? nil
		}
		#expect(result == .cancelled)
	}

	@Test(
		"TestHostFallbackName",
		arguments: [
			("db.corp.example.com", "db", "db.corp.example.com."),
			("db.corp", "db.corp", "db.corp."),
			("foo", "foo.", "foo."),
			("foo", "foo", "foo"),
			("Foo", "Foo", "Foo"),
			("db.tail-scale.ts.net", "db", "db.tail-scale.ts.net."),
		]
	)
	func hostFallbackName(candidate: String, host: String, expected: String) {
		#expect(NameLookup.hostFallbackName(candidate: candidate, host: host) == expected)
	}

	// MARK: Helpers

	enum Failure: Error, Equatable {
		case unreachable
		case canceled
		case deadline
	}

	enum Fake: Sendable {
		case addresses([String])
		case notFound
		case serverFailure
	}

	actor HostRecorder {
		private(set) var names: [String] = []
		func record(_ name: String) { names.append(name) }
	}

	/// `NameLookup.lookUp` with this suite's failure type.
	static func run(
		_ host: String,
		families: LookupFamilies,
		searchDomains: [String],
		query: @escaping @Sendable (String, DNSRecordType) async -> (DNSQueryOutcome<Failure>, routed: Bool),
		hostLookup: (@Sendable (String, LookupFamilies) async -> HostLookupOutcome<Failure>)?
	) async throws(NameLookupError<Failure>) -> [IPAddress] {
		try await NameLookup.lookUp(
			host,
			families: families,
			searchDomains: searchDomains,
			query: query,
			hostLookup: hostLookup
		)
	}

	/// TestDNSResolverFakeQuery's fake: names under `routed` are routed, and a
	/// missing name has NOERROR without records.
	static func lookUp(
		_ host: String,
		families: LookupFamilies,
		routed: String,
		_ answers: [String: Fake],
		search: [String] = []
	) async throws(NameLookupError<Failure>) -> [IPAddress] {
		try await Self.run(
			host,
			families: families,
			searchDomains: search,
			query: { name, type in
				let isRouted = name == routed || name.hasSuffix("." + routed)
				switch answers[name] {
				case .addresses(let texts)?:
					let addresses = texts.compactMap { try? IPAddressText($0).address }.filter {
						$0.isIPv4 == (type == .a)
					}
					return (addresses.isEmpty ? .notFound : .addresses(addresses), isRouted)
				case .serverFailure?: return (.serverFailure, isRouted)
				case .notFound?, nil: return (.notFound, isRouted)
				}
			},
			hostLookup: nil
		)
	}

	static func classify(_ bytes: [UInt8], _ query: DNSQuery) throws -> Classified {
		switch NameLookup.classify(try DNSResponse(bytes, answering: query), for: query) {
		case .addresses(let addresses): .addresses(addresses)
		case .notFound: .notFound
		case .serverFailure: .serverFailure
		case .failure: .failure
		}
	}

	enum Classified: Equatable {
		case addresses([IPAddress])
		case notFound
		case serverFailure
		case failure
	}

	static func answer(_ name: String, type: UInt16, rdata: [UInt8]) -> [UInt8] {
		encode(name) + [UInt8(type >> 8), UInt8(type & 0xFF), 0, 1, 0, 0, 0, 5, 0, UInt8(rdata.count)] + rdata
	}

	static func reply(to query: DNSQuery, rcode: UInt8 = 0, truncated: Bool = false, answers: [[UInt8]] = []) -> [UInt8]
	{
		var bytes: [UInt8] = [
			UInt8(query.id >> 8), UInt8(query.id & 0xFF), 0x81 | (truncated ? 0x02 : 0), 0x80 | rcode,
		]
		bytes += [0, 1, 0, UInt8(answers.count), 0, 0, 0, 0]
		bytes += encode(query.name) + [0, UInt8(query.type.rawValue), 0, 1]
		return bytes + answers.flatMap(\.self)
	}

	static func encode(_ name: String) -> [UInt8] {
		name.split(separator: ".").flatMap { [UInt8($0.utf8.count)] + Array($0.utf8) } + [0]
	}
}

extension NameLookupError: Equatable where Failure: Equatable {
	static func == (lhs: Self, rhs: Self) -> Bool {
		switch (lhs, rhs) {
		case (.notFound, .notFound), (.serverFailure, .serverFailure), (.cancelled, .cancelled): true
		case (.failed(let a), .failed(let b)): a == b
		default: false
		}
	}
}
