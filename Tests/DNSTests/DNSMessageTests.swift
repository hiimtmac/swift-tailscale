// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// RFC 1035 query/reply handling for forwarded public lookups, checked against
// hand-built wire messages in the shape golang.org/x/net/dns/dnsmessage writes.
import BART
import Control
import DNS
import Testing

@Suite("DNS messages for forwarded lookups")
struct DNSMessageTests {
	@Test("A query carries one question, recursion desired and EDNS(0) at 1232 bytes")
	func query() throws {
		let query = try DNSQuery(id: 0xBEEF, name: "WWW.Example.COM.", type: .aaaa)
		#expect(query.name == "www.example.com")
		#expect(
			query.bytes == [
				0xBE, 0xEF, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 1,
				3, 0x77, 0x77, 0x77, 7, 0x65, 0x78, 0x61, 0x6D, 0x70, 0x6C, 0x65, 3, 0x63, 0x6F, 0x6D, 0,
				0, 28, 0, 1,
				0, 0, 41, 0x04, 0xD0, 0, 0, 0, 0, 0, 0,
			]
		)
	}

	@Test("Names that cannot be sent are rejected", arguments: ["", ".", "a..b", "ü.example", "a b.example"])
	func invalidNames(name: String) {
		#expect(throws: DNSMessageError.invalidName) { try DNSQuery(id: 1, name: name, type: .a) }
	}

	@Test("Over-long labels and names are rejected")
	func longNames() {
		#expect(throws: DNSMessageError.invalidName) {
			try DNSQuery(id: 1, name: String(repeating: "a", count: 64) + ".example", type: .a)
		}
		let long = Array(repeating: String(repeating: "a", count: 63), count: 4).joined(separator: ".")
		#expect(throws: DNSMessageError.invalidName) { try DNSQuery(id: 1, name: long, type: .a) }
	}

	@Test("A compressed CNAME chain yields the final addresses and the lowest TTL")
	func cnameChain() throws {
		let query = try DNSQuery(id: 7, name: "www.example.com", type: .a)
		var reply = Self.header(id: 7, answers: 3) + Self.question(query)
		// www.example.com CNAME edge.example.net (TTL 300), compressed owner.
		reply += [0xC0, 12, 0, 5, 0, 1] + Self.ttl(300)
		let target = Self.encode("edge.example.net")
		reply += [0, UInt8(target.count)] + target
		let edgeOffset = reply.count - target.count
		// edge.example.net A 192.0.2.10 (TTL 60) and A 192.0.2.11 (TTL 120).
		for (last, ttl) in [(10, 60), (11, 120)] as [(UInt8, UInt32)] {
			reply += [0xC0, UInt8(edgeOffset), 0, 1, 0, 1] + Self.ttl(ttl) + [0, 4, 192, 0, 2, last]
		}
		let response = try DNSResponse(reply, answering: query)
		#expect(response.code == .noError)
		let (addresses, ttl) = response.addresses(for: query)
		#expect(try addresses == [address("192.0.2.10"), address("192.0.2.11")])
		#expect(ttl == 60)
	}

	@Test("AAAA answers, NXDOMAIN and other codes are reported")
	func codes() throws {
		let query = try DNSQuery(id: 9, name: "example.com", type: .aaaa)
		var answer = Self.header(id: 9, answers: 1) + Self.question(query)
		answer +=
			[0xC0, 12, 0, 28, 0, 1] + Self.ttl(30) + [0, 16, 0x20, 0x01, 0x0D, 0xB8] + Array(repeating: 0, count: 11)
			+ [1]
		let response = try DNSResponse(answer, answering: query)
		#expect(try response.addresses(for: query).addresses == [address("2001:db8::1")])
		let missing = try DNSResponse(Self.header(id: 9, code: 3) + Self.question(query), answering: query)
		#expect(missing.code == .nameError)
		let failed = try DNSResponse(Self.header(id: 9, code: 2) + Self.question(query), answering: query)
		#expect(failed.code == .failure(2))
		#expect(failed.addresses(for: query).addresses.isEmpty)
	}

	@Test("Replies to another query, with a forward pointer or truncated, are malformed")
	func malformed() throws {
		let query = try DNSQuery(id: 5, name: "example.com", type: .a)
		let good = Self.header(id: 5) + Self.question(query)
		#expect(throws: DNSMessageError.malformed) {
			try DNSResponse(Self.header(id: 6) + Self.question(query), answering: query)
		}
		let other = try DNSQuery(id: 5, name: "example.org", type: .a)
		#expect(throws: DNSMessageError.malformed) {
			try DNSResponse(Self.header(id: 5) + Self.question(other), answering: query)
		}
		// A query (QR clear) is not a reply.
		var request = good
		request[2] = 0x01
		#expect(throws: DNSMessageError.malformed) { try DNSResponse(request, answering: query) }
		for length in 0..<good.count {
			#expect(throws: DNSMessageError.malformed) { try DNSResponse(Array(good[..<length]), answering: query) }
		}
		// A pointer to itself or forward never terminates in a naive parser.
		var loop = Self.header(id: 5, answers: 1) + Self.question(query)
		loop += [0xC0, UInt8(loop.count), 0, 1, 0, 1] + Self.ttl(1) + [0, 4, 1, 2, 3, 4]
		#expect(throws: DNSMessageError.malformed) { try DNSResponse(loop, answering: query) }
	}

	@Test("A truncated reply is marked so the lookup retries over TCP")
	func truncated() throws {
		let query = try DNSQuery(id: 3, name: "example.com", type: .a)
		var reply = Self.header(id: 3, questions: 0)
		reply[2] |= 0x02
		#expect(try DNSResponse(reply, answering: query).truncated)
	}

	@Test("A CNAME loop ends without an answer")
	func cnameLoop() throws {
		let query = try DNSQuery(id: 4, name: "a.example", type: .a)
		var reply = Self.header(id: 4, answers: 2) + Self.question(query)
		let b = Self.encode("b.example")
		reply += [0xC0, 12, 0, 5, 0, 1] + Self.ttl(5) + [0, UInt8(b.count)] + b
		let bOffset = reply.count - b.count
		reply += [0xC0, UInt8(bOffset), 0, 5, 0, 1] + Self.ttl(5) + [0, 2, 0xC0, 12]
		#expect(try DNSResponse(reply, answering: query).addresses(for: query).addresses.isEmpty)
	}

	static func header(id: UInt16, code: UInt8 = 0, questions: UInt8 = 1, answers: UInt8 = 0) -> [UInt8] {
		[UInt8(id >> 8), UInt8(id & 0xFF), 0x81, 0x80 | code, 0, questions, 0, answers, 0, 0, 0, 0]
	}

	static func question(_ query: DNSQuery) -> [UInt8] {
		encode(query.name) + [0, UInt8(query.type.rawValue), 0, 1]
	}

	static func encode(_ name: String) -> [UInt8] {
		name.split(separator: ".").flatMap { [UInt8($0.utf8.count)] + Array($0.utf8) } + [0]
	}

	static func ttl(_ value: UInt32) -> [UInt8] {
		[UInt8(value >> 24), UInt8(value >> 16 & 0xFF), UInt8(value >> 8 & 0xFF), UInt8(value & 0xFF)]
	}
}

/// A parsed address, for comparing answers.
func address(_ text: String) throws -> BART::IPAddress {
	try IPAddressText(text).address
}
