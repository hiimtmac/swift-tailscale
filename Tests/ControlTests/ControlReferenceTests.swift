// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from tailscale-rs b44db0da2dc2cc4becd58d1337e81267cf426e17.
import Control
import JSONSupport
import NewCodable
import Testing

@Suite("ts_control_serde::parsing_tests")
struct ControlParsingTests {
	@Test("test_map_response_parse")
	func mapResponse() throws {
		let response = try ControlJSON.decode(
			MapResponse.self,
			from: Array(ControlFixtures.mapResponse.utf8).span
		)
		#expect(response.peersChanged?.count == 5)
		#expect(
			response.dnsConfig?.routes["ts.net."]??.last??.addr.text
				== "https://dns.nextdns.io/abc123?device_id=12345&device_name=nextdns-test&device_model=potato4&device_ip=100.123.123.123"
		)
	}

	@Test("test_node_parse")
	func node() throws {
		_ = try ControlJSON.decode(Node.self, from: Array(ControlFixtures.node.utf8).span)
	}

	@Test("test_derp_map_omit_default_regions")
	func omitDefaultRegions() throws {
		let map = try ControlJSON.decode(
			DerpMap.self,
			from: Array(ControlFixtures.derpMapOdr.utf8).span
		)
		#expect(map.omitDefaultRegions)
	}
}

@Suite("ts_control_serde")
struct ControlModelTests {
	@Test("derp_map::test::ip_usage")
	func ipUsage() throws {
		#expect(try ControlJSON.decode(DerpIPv4Usage.self, from: Array(#""""#.utf8).span) == .useDNS)
		#expect(
			try ControlJSON.decode(DerpIPv4Usage.self, from: Array(#""none""#.utf8).span) == .disabled
		)
		#expect(
			try ControlJSON.decode(DerpIPv4Usage.self, from: Array(#""1.2.3.4""#.utf8).span)
				== .fixed(IPAddressText("1.2.3.4"))
		)
	}

	@Test("dial_plan::test::dial_plan")
	func dialPlan() throws {
		let plan = try ControlJSON.decode(
			ControlDialPlan.self,
			from: Array(ControlFixtures.dialPlan.utf8).span
		)
		#expect(plan.candidates.count == 10)
		for candidate in plan.candidates { #expect(candidate.ip != nil || candidate.aceHost != nil) }
	}

	@Test("netmap::test::endpoint")
	func endpoint() throws {
		let request = try ControlJSON.decode(
			MapRequest.self,
			from: Array(ControlFixtures.endpoint.utf8).span
		)
		#expect(
			try request.endpoints == [Endpoint(address: SocketAddressText("1.2.3.4:80"), type: .local)]
		)
		_ = try ControlJSON.encode(request)
	}

	@Test("ping::tests::test_c2n_ping_request_deserialize")
	func ping() throws {
		let request = try ControlJSON.decode(
			PingRequest.self,
			from: Array(ControlFixtures.ping.utf8).span
		)
		#expect(
			request.url == "https://unused/c2n/s1/nLzY4qgWws11CNTRL/f84a9d4d06bc5c09fb9806e78f73d6fa"
		)
		#expect(request.urlIsNoise)
		#expect(request.types == [.c2n])
		#expect(request.ip == nil)
		#expect(
			request.payload
				== Array(
					"POST /echo HTTP/1.1\r\nHost: \r\nUser-Agent: Go-http-client/1.1\r\nTransfer-Encoding: chunked\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\na\r\nping=hello\r\n0\r\n\r\n"
						.utf8
				)
		)
	}
}

@Suite("ts_control_serde::util")
struct ControlUtilityTests {
	@Test("mk_option_deserializer (Rustdoc)")
	func optionalSentinel() throws {
		// The contextual New Codable adapter replaces the serde helper macro.
		struct Model: ControlValue {
			let value: Int?

			static func decode<D: JSONDecoderProtocol & ~Escapable>(
				from decoder: inout D,
				context: inout ControlDecodingContext
			) throws(CodingError.Decoding) -> Self {
				var number: Int?
				try decoder.decodeStruct { object throws(CodingError.Decoding) in
					var known = false
					try object.decodeEachField { key throws(CodingError.Decoding) in
						known = key.matches("value")
					} andValue: { field throws(CodingError.Decoding) in
						if known {
							number = try CheckedJSONInteger<Int>.decodeValue(from: &field)
						} else {
							_ = try field.decode(JSONIgnoredValue.self)
						}
					}
				}
				guard let number else { throw .init(kind: .dataCorrupted) }
				return Self(value: number > 2 ? number : nil)
			}

			func encode(
				to encoder: inout JSONDirectEncoder,
				context: inout ControlEncodingContext
			) throws(CodingError.Encoding) {
				try encoder.encodeDictionary { object throws(CodingError.Encoding) in
					try object.encode(key: "value") { field throws(CodingError.Encoding) in
						if let value { try field.encode(value) } else { try field.encodeNil() }
					}
				}
			}
		}
		#expect(try Model.decodeFixture(#"{"value":1}"#).value == nil)
		#expect(try Model.decodeFixture(#"{"value":4}"#).value == 4)
	}
}
