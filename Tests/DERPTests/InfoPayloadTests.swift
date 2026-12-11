// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// New tests against Go's DERP wire policy.

import Testing

@testable import DERP

@Suite("DERP info JSON (new Go-policy tests)")
struct InfoPayloadTests {
	@Test("ordinary client advertises version and false ping acknowledgement only")
	func client() throws {
		let bytes = try ClientInfoPayload().encode()
		#expect(String(decoding: bytes, as: UTF8.self) == #"{"CanAckPings":false,"version":2}"#)
	}

	@Test("Server info rejects more than 127 nested containers, as the reference's serde_json")
	func nesting() throws {
		func info(_ depth: Int) -> [UInt8] {
			Array(
				("{\"version\":2,\"future\":" + String(repeating: "[", count: depth)
					+ String(repeating: "]", count: depth) + "}").utf8
			)
		}
		#expect(try ServerInfoPayload.decode(info(63).span).version == 2)
		#expect(throws: HandshakeError.invalidJSON) { try ServerInfoPayload.decode(info(127).span) }
	}

	@Test("Go field spellings, case aliases, defaults and native integer range")
	func server() throws {
		for key in [
			"TokenBucketBytesPerSecond", "tokenBucketBytesPerSecond", "TOKENBUCKETBYTESPERSECOND",
		] {
			let bytes = Array("{\"VERSION\":99,\"\(key)\":2147483648,\"TokenBucketBytesBurst\":-4}".utf8)
			if Int.bitWidth == 32 {
				#expect(throws: HandshakeError.invalidJSON) { try ServerInfoPayload.decode(bytes.span) }
				continue
			}
			let info = try ServerInfoPayload.decode(bytes.span)
			#expect(info.version == 99)
			#expect(Int64(info.tokenBucketBytesPerSecond) == 2_147_483_648)
			#expect(info.tokenBucketBytesBurst == -4)
		}
		for json in [
			"{}", "null", #"{"version":null,"unknown":{"a":[1,true]},"token_bucket_bytes_burst":7}"#,
			#"{"unknown":[",}",",]",{"x":"escaped\\\"quote"}]}"#,
		] {
			let bytes = Array(json.utf8)
			#expect(try ServerInfoPayload.decode(bytes.span) == ServerInfoPayload())
		}
	}

	@Test(
		"invalid JSON, wrong types, overflow and trailing data reject",
		arguments: [
			"", "[]", "true", "{}{}", "{} trailing", #"{"version":"2"}"#,
			#"{"version":9223372036854775808}"#, #"{"version":-9223372036854775809}"#,
			#"{"TokenBucketBytesBurst":true}"#, #"{"version":1.5}"#,
			#"{"version":2,}"#, #"{"version":2,"unknown":[1,]}"#,
			#"{"version":2,"unknown":{"x":1,}}"#,
			#"{"version":2,/*comment*/"unknown":1}"#,
		]
	)
	func rejection(_ json: String) {
		let bytes = Array(json.utf8)
		#expect(throws: HandshakeError.invalidJSON) { try ServerInfoPayload.decode(bytes.span) }
	}
}
