// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from Go v1.90.0 disco.TestMarshalAndParse, implemented Rust message types only.
import Disco
import Testing

@Suite("disco.TestMarshalAndParse")
struct DiscoGoldenTests {
	@Test("Go golden encodings and explicit legacy Ping canonicalization")
	func golden() throws {
		var count = 0
		for line in discoGoGoldenCases.split(separator: "\n") {
			let parts = line.split(separator: "|")
			let input = discoHexBytes(parts[1])
			let message = try Plaintext(input.span)
			let encoded: [UInt8]
			switch message.type {
			case .ping:
				let ping = try message.ping()
				encoded = try discoEncoded(capacity: ping.encodedSize) { output throws(WireError) in
					try ping.write(to: &output)
				}
			case .pong:
				let pong = try message.pong()
				encoded = try discoEncoded(capacity: Pong.encodedSize) { output throws(WireError) in
					try pong.write(to: &output)
				}
			case .callMeMaybe:
				let cmm = try message.callMeMaybe()
				var endpoints = [Endpoint]()
				for i in 0..<cmm.count { endpoints.append(cmm[i]) }
				encoded = try discoEncoded(capacity: input.count) { output throws(WireError) in
					try CallMeMaybe.write(endpoints: endpoints.span, to: &output)
				}
			default:
				Issue.record("Unexpected golden message")
				continue
			}
			let expected =
				input[0] == 1 && input.count < 46
				? Array(input.prefix(14)) + [UInt8](repeating: 0, count: 32) + Array(input.dropFirst(14))
				: input
			#expect(encoded == expected, "\(parts[0])")
			count += 1
		}
		#expect(count == 8)
	}
}
