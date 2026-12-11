// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Control
import Testing

@Suite("Control numeric address parsing")
struct ControlAddressParsingTests {
	@Test("Pinned Go and Rust Control prefix field corpus follows Go wire policy")
	func prefixReferenceCorpus() throws {
		let rows = ControlPrefixReferenceFixtures.records.split(separator: "\n")
		#expect(rows.count == 258)
		for row in rows {
			let fields = row.split(separator: "|", maxSplits: 3)
			try #require(fields.count == 4)
			try #require(["true", "false"].contains(fields[1]))
			try #require(["true", "false"].contains(fields[2]))
			let bytes = Array(fields[3].utf8)
			let accepted: Bool
			switch fields[0] {
			case "node": accepted = (try? ControlJSON.decode(Node.self, from: bytes.span)) != nil
			case "host": accepted = (try? ControlJSON.decode(HostInfo.self, from: bytes.span)) != nil
			case "filter": accepted = (try? ControlJSON.decode(FilterRule.self, from: bytes.span)) != nil
			default:
				Issue.record("Unexpected reference model: \(fields[0])")
				continue
			}
			#expect(accepted == (fields[1] == "true"), "\(row)")
		}
	}

	@Test("Pinned Go and Rust scoped Control fields follow Go wire authority")
	func scopeReferenceCorpus() throws {
		let rows = ControlScopeReferenceFixtures.records.split(separator: "\n")
		#expect(rows.count == 80)
		for row in rows {
			let fields = row.split(separator: "|", maxSplits: 3)
			try #require(fields.count == 4)
			let bytes = Array(fields[3].utf8)
			let accepted: Bool
			switch fields[0] {
			case "node": accepted = (try? ControlJSON.decode(Node.self, from: bytes.span)) != nil
			case "map": accepted = (try? ControlJSON.decode(MapResponse.self, from: bytes.span)) != nil
			case "request": accepted = (try? ControlJSON.decode(MapRequest.self, from: bytes.span)) != nil
			default:
				Issue.record("Unexpected reference model: \(fields[0])")
				continue
			}
			#expect(accepted == (fields[1] == "true"), "\(row)")
		}
	}

	@Test("Go filter scopes preserve wire text but produce zone-free network prefixes")
	func scopedFilters() throws {
		for text in ["fe80::1%eth0", "fe80::1%1", "fe80::1%eth-a-b"] {
			let value = try IPRange(text)
			#expect(value.text == text)
			#expect(value.prefixes.map(\.text) == ["fe80::1/128"])
			#expect(try value.contains(IPAddressText("fe80::1")))
			#expect(try !value.contains(IPAddressText("fe80::1%eth0")))
			let json = Array("{\"SrcIPs\":[\"\(text)\"]}".utf8)
			_ = try ControlJSON.decode(FilterRule.self, from: json.span)
		}
		let text = "fe80::1%eth0-fe80::2%eth1"
		let range = try IPRange(text)
		#expect(range.text == text)
		#expect(range.prefixes.map(\.text) == ["fe80::1/128", "fe80::2/128"])
		for text in ["fe80::1%eth0/128", "fe80::1%", "192.0.2.1%eth0"] {
			#expect(throws: ControlJSONError.invalidJSON) { try IPRange(text) }
		}
	}

	@Test("Go scoped IPv6 addresses retain exact zone bytes and canonical numeric text")
	func scopedAddresses() throws {
		for zone in ["eth0", "1", "0", "0001", "a%b", "é", "e\u{301}", "a:b", "a/b", "a\0b"] {
			for numeric in ["fe80::1", "2001:db8::1", "::ffff:192.0.2.1"] {
				let text = numeric + "%" + zone
				let ip = try IPAddressText(text)
				#expect(ip.text.utf8.elementsEqual(text.utf8))
				#expect(try IPAddressText(ip.text) == ip)
				let socket = try SocketAddressText("[" + text + "]:080")
				#expect(socket.text == "[" + text + "]:80")
				#expect(throws: ControlJSONError.invalidJSON) { try IPPrefixText(text + "/64") }
				let bytes = try ControlJSON.encode(ip)
				#expect(try ControlJSON.decode(IPAddressText.self, from: bytes.span) == ip)
			}
		}
		let plain = try IPAddressText("fe80::1")
		let first = try IPAddressText("fe80::1%1")
		let second = try IPAddressText("fe80::1%2")
		#expect(plain != first)
		#expect(plain < first && first < second)
		#expect(try IPAddressText("fe80::1%é") != IPAddressText("fe80::1%e\u{301}"))
		#expect(throws: ControlJSONError.invalidJSON) { try IPAddressText("192.0.2.1%eth0") }
	}

	@Test("Every IPv4 octet preserves its position and value")
	func ipv4Octets() throws {
		for position in 0..<4 {
			for octet in 0...255 {
				var parts = ["0", "0", "0", "0"]
				parts[position] = String(octet)
				let address = try IPAddressText(parts.joined(separator: "."))
				#expect(address.isIPv4)
				#expect(address.number == UInt128(octet) << ((3 - position) * 8))
			}
		}
	}

	@Test("Every IPv6 compression position and width preserves the numeric address")
	func compression() throws {
		for start in 0..<8 {
			for width in 1...(8 - start) {
				var words = Array(repeating: UInt16(0xabcd), count: 8)
				for index in start..<(start + width) { words[index] = 0 }
				let left = words[..<start].map { String($0, radix: 16) }.joined(separator: ":")
				let right = words[(start + width)...].map { String($0, radix: 16) }.joined(separator: ":")
				let expected = words.reduce(UInt128(0)) { $0 << 16 | UInt128($1) }
				for text in [
					left + "::" + right, words.map { String($0, radix: 16) }.joined(separator: ":"),
				] {
					let address = try IPAddressText(text)
					#expect(!address.isIPv4)
					#expect(address.number == expected)
					#expect(try IPAddressText(address.text) == address)
				}
			}
		}
	}

	@Test("IPv6 hex boundaries and dotted suffixes retain their family")
	func ipv6Values() throws {
		let cases: [(String, UInt128)] = [
			("FFFF:FFFF:FFFF:FFFF:FFFF:FFFF:FFFF:FFFF", UInt128.max),
			(
				"0000:0001:0002:0003:0004:0005:0006:0007",
				UInt128(0x0001_0002_0003) << 64 | 0x0004_0005_0006_0007
			),
			("::192.0.2.1", UInt128(0xc000_0201)),
			("::FFFF:192.0.2.1", UInt128(0xffff_c000_0201)),
			("1:2:3:4:5:6:192.0.2.1", UInt128(0x0001_0002_0003_0004) << 64 | 0x0005_0006_c000_0201),
			("1:2:3:4:5::192.0.2.1", UInt128(0x0001_0002_0003_0004) << 64 | 0x0005_0000_c000_0201),
		]
		for (text, expected) in cases {
			let address = try IPAddressText(text)
			#expect(!address.isIPv4)
			#expect(address.number == expected)
		}
	}

	@Test(
		"Malformed numeric addresses reject at component and compression boundaries",
		arguments: [
			"", "1", "1.2.3", "1.2.3.4.5", ".1.2.3", "1.2.3.", "1..2.3", "01.2.3.4",
			"1.02.3.4", "1.2.003.4", "1.2.3.000", "256.0.0.1", "1.2.3.9999999999999999999",
			"+1.2.3.4", "-1.2.3.4", " 1.2.3.4", "1.2.3.4\n", "1.2.3.４", "1.2.3.4\0",
			":", ":::1", "1:::", "1::2::3", "1:2:3:4:5:6:7", "1:2:3:4:5:6:7:8:9",
			":1:2:3:4:5:6:7", "1:2:3:4:5:6:7:", "1:2:3:4:5:6:7:8::", "::1:2:3:4:5:6:7:8",
			"10000::", "00000::", "0x1::", "+1::", "g::", "fe80::1%", "[::1]",
			"::ffff:192.0.2.01", "::ffff:256.0.0.1", "::ffff:1.2.3", "192.0.2.1::",
			"1:192.0.2.1::", "::192.0.2.1:1", "1:2:3:4:5:6::192.0.2.1",
			"1:2:3:4:5:6:7:192.0.2.1", "1:2:3:4:5:192.0.2.1", "::1\0", "::１", "::1 ",
		]
	)
	func invalidAddress(_ text: String) {
		#expect(throws: ControlJSONError.invalidJSON) { try IPAddressText(text) }
	}

	@Test("Canonical prefix lengths keep host bits")
	func prefixes() throws {
		for text in ["192.0.2.129", "2001:db8::1234", "::ffff:192.0.2.1"] {
			let address = try IPAddressText(text)
			for length in 0...address.bitCount {
				let prefix = try IPPrefixText(text + "/" + String(length))
				#expect(prefix.ip == address)
				#expect(prefix.length == UInt8(length))
			}
		}
	}

	@Test("Go Control prefix fields reject every leading-zero length spelling")
	func paddedPrefixes() throws {
		// Go netip.Prefix rejects all padding. Pinned ipnet accepts some short
		// spellings; retain both field-level reference results in the policy report.
		for text in ["192.0.2.129", "2001:db8::1234", "::ffff:192.0.2.1"] {
			let address = try IPAddressText(text)
			for length in 0...address.bitCount {
				for count in 1...4 {
					let spelling = String(repeating: "0", count: count) + String(length)
					#expect(throws: ControlJSONError.invalidJSON) {
						try IPPrefixText(text + "/" + spelling)
					}
				}
			}
		}
	}

	@Test("Padded prefix rejection reaches Control model fields and escaped JSON")
	func paddedPrefixFields() {
		for prefix in ["192.0.2.129/01", "2001:db8::1234/064", "::/00024", #"::/\u0030\u0031"#] {
			for field in ["Addresses", "AllowedIPs", "PrimaryRoutes"] {
				let bytes = Array("{\"\(field)\":[\"\(prefix)\"]}".utf8)
				#expect(throws: ControlJSONError.invalidJSON) {
					try ControlJSON.decode(Node.self, from: bytes.span)
				}
			}
			let host = Array("{\"RoutableIPs\":[\"\(prefix)\"]}".utf8)
			#expect(throws: ControlJSONError.invalidJSON) {
				try ControlJSON.decode(HostInfo.self, from: host.span)
			}
			let grant = Array("{\"Dsts\":[\"\(prefix)\"]}".utf8)
			#expect(throws: ControlJSONError.invalidJSON) {
				try ControlJSON.decode(CapGrant.self, from: grant.span)
			}
			let map = Array("{\"PeersChanged\":[{\"AllowedIPs\":[\"\(prefix)\"]}]}".utf8)
			#expect(throws: ControlJSONError.invalidJSON) {
				try ControlJSON.decode(MapResponse.self, from: map.span)
			}
		}
	}

	@Test(
		"Malformed prefixes reject without overflowing",
		arguments: [
			"1.2.3.4", "/24", "1.2.3.4/", "1.2.3.4/33", "::/129", "::/256",
			"::/99999999999999999999", "::/+1", "::/-1", "::/1/2", "::/1 ", "::/１",
		]
	)
	func invalidPrefix(_ text: String) {
		#expect(throws: ControlJSONError.invalidJSON) { try IPPrefixText(text) }
	}

	@Test("Socket ports retain zero, leading zeroes and the UInt16 boundary")
	func sockets() throws {
		for text in ["192.0.2.1", "::1", "::ffff:192.0.2.1"] {
			let ip = try IPAddressText(text)
			for port in [0, 1, 443, 65535] {
				for spelling in [String(port), "000" + String(port)] {
					let text = (ip.isIPv4 ? text : "[" + text + "]") + ":" + spelling
					let socket = try SocketAddressText(text)
					#expect(socket.ip == ip)
					#expect(socket.port == UInt16(port))
				}
			}
		}
	}

	@Test(
		"Socket delimiters and ports reject malformed input",
		arguments: [
			"", "1.2.3.4", "1.2.3.4:", ":80", "[1.2.3.4]:80", "::1:80", "[::1:80",
			"::1]:80", "[[::1]]:80", "[::]:65536", "[::]:99999999999999999999999",
			"[::]:-1", "[::]:+1", "[::]: 80", "[::]:80 ", "[::]:８０", "[::%]:80",
		]
	)
	func invalidSocket(_ text: String) {
		#expect(throws: ControlJSONError.invalidJSON) { try SocketAddressText(text) }
	}

	@Test("Escaped JSON address characters still decode through the guarded model codec")
	func escapedJSON() throws {
		let bytes = Array(
			#"{"Addresses":["192\u002e0.2.1\u002f24","2001\u003adb8::1/64"],"Endpoints":["\u005b::1\u005d:443"]}"#
				.utf8
		)
		let node = try ControlJSON.decode(Node.self, from: bytes.span)
		#expect(node.addresses.map(\.text) == ["192.0.2.1/24", "2001:db8::1/64"])
		#expect(node.endpoints.map(\.text) == ["[::1]:443"])
	}

	@Test(
		"Numeric address codecs require JSON strings",
		arguments: ["null", "false", "0", "[]", "{}"]
	)
	func jsonTypes(_ text: String) {
		let bytes = Array(text.utf8)
		#expect(throws: ControlJSONError.invalidJSON) {
			try ControlJSON.decode(IPAddressText.self, from: bytes.span)
		}
		#expect(throws: ControlJSONError.invalidJSON) {
			try ControlJSON.decode(IPPrefixText.self, from: bytes.span)
		}
		#expect(throws: ControlJSONError.invalidJSON) {
			try ControlJSON.decode(SocketAddressText.self, from: bytes.span)
		}
	}

	@Test("Long decimal inputs reject padded prefixes and preserve padded ports")
	func longDecimal() throws {
		let zeroes = String(repeating: "0", count: 65_536)
		#expect(throws: ControlJSONError.invalidJSON) { try IPPrefixText("::/" + zeroes + "128") }
		#expect(try SocketAddressText("[::]:" + zeroes + "65535").port == 65535)
		for text in ["[::]:" + zeroes + "65536", "[::]:" + String(repeating: "9", count: 65_536)] {
			#expect(throws: ControlJSONError.invalidJSON) { try SocketAddressText(text) }
		}
		#expect(throws: ControlJSONError.invalidJSON) { try IPAddressText(zeroes + ".0.0.0") }
	}
}
