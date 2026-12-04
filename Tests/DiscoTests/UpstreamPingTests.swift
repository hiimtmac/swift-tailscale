// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Swift-authored regressions for Go v1.104.1 disco.parsePing,
// commit 7f4efe814ff14b064eb080344389ceb9ea2d37ac. Preserve normal Rust encoding.
import Disco
import Keys
import Testing

@Suite("Disco current Go Ping receive policy")
struct DiscoUpstreamPingTests {
	@Test("An all-zero key-sized tail remains padding", arguments: [0, 1, 31, 32, 33, 64, 1200])
	func zeroTail(count: Int) throws {
		let bytes: [UInt8] = [1, 0] + Array(1...12) + [UInt8](repeating: 0, count: count)
		let ping = try Plaintext(bytes.span).ping()
		#expect(ping.nodeKey == NodePublicKey(bytes: .init(repeating: 0)))
		#expect(ping.padding.count == count)
		let encoded = try discoEncoded(capacity: ping.encodedSize) { output throws(WireError) in
			try ping.write(to: &output)
		}
		// Receive follows Go; normal Rust encoding explicitly writes a zero node key.
		#expect(encoded == Array(bytes.prefix(14)) + [UInt8](repeating: 0, count: 32 + count))
	}

	@Test("Any nonzero key byte distinguishes a present key", arguments: 0..<32)
	func nonzeroKey(index: Int) throws {
		var bytes: [UInt8] = [1, 255] + Array(1...12) + [UInt8](repeating: 0, count: 35)
		bytes[14 + index] = 1
		bytes[48] = 99
		let ping = try Plaintext(bytes.span).ping()
		#expect(ping.nodeKey.bytes[index] == 1)
		#expect(discoArray(ping.padding) == [0, 0, 99])
	}

	@Test("Nonzero bytes after an absent key remain padding")
	func nonzeroPadding() throws {
		let tail = [UInt8](repeating: 0, count: 32) + [1, 2, 3]
		let bytes: [UInt8] = [1, 0] + Array(1...12) + tail
		let ping = try Plaintext(bytes.span).ping()
		#expect(ping.nodeKey == NodePublicKey(bytes: .init(repeating: 0)))
		#expect(discoArray(ping.padding) == tail)
	}
}
