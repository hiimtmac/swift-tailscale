// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Adapted from ts_control::client::connect::tests at b44db0da2dc2cc4becd58d1337e81267cf426e17.
import Control
import Testing

@Suite("ts_control::client::connect::tests")
struct ControlEarlyPayloadReferenceTests {
	@Test("challenge_present")
	func challengePresent() throws {
		let json = Array(#"{"nodeKeyChallenge":"test"}"#.utf8)
		let payload = Array("HTTP/2 data after challenge".utf8)
		let data = challenge(json) + payload
		let inspected = try ControlEarlyPayload.bytesToSkip(in: data.span)
		let skip = try #require(inspected)
		#expect(Array(data.dropFirst(skip)) == payload)
	}

	@Test("challenge_absent")
	func challengeAbsent() throws {
		let payload = Array("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".utf8)
		let inspected = try ControlEarlyPayload.bytesToSkip(in: payload.span)
		let skip = try #require(inspected)
		#expect(Array(payload.dropFirst(skip)) == payload)
	}
}

@Suite("Control early payload boundaries")
struct ControlEarlyPayloadSafetyTests {
	@Test("Every incomplete prefix waits without consuming bytes")
	func fragmentation() throws {
		let data = challenge(Array(#"{"nodeKeyChallenge":"test"}"#.utf8))
		for length in 0..<data.count {
			#expect(try ControlEarlyPayload.bytesToSkip(in: data.span.extracting(..<length)) == nil)
		}
		#expect(try ControlEarlyPayload.bytesToSkip(in: data.span) == data.count)
	}

	@Test("Length is big endian and bounded before buffering the body")
	func lengths() throws {
		for count in [0, 1, 255, 256, 1024, 1025, 10 * 1024 * 1024] {
			let data = challenge(Array(repeating: 42, count: count))
			#expect(try ControlEarlyPayload.bytesToSkip(in: data.span) == data.count)
		}
		for count: UInt32 in [10 * 1024 * 1024 + 1, .max] {
			let header = challengeHeader(count)
			#expect(throws: ControlEarlyPayloadError.tooLong) {
				try ControlEarlyPayload.bytesToSkip(in: header.span)
			}
		}
	}

	@Test("HTTP/2 frame header is retained, including a partial magic match")
	func noChallenge() throws {
		for data: [UInt8] in [[0, 0, 0, 4, 0, 0, 0, 0, 0], [255, 255, 255, 84, 0, 0, 0, 0, 0]] {
			#expect(try ControlEarlyPayload.bytesToSkip(in: data.span) == 0)
		}
	}
}

private func challenge(_ json: [UInt8]) -> [UInt8] {
	challengeHeader(UInt32(json.count)) + json
}

private func challengeHeader(_ count: UInt32) -> [UInt8] {
	[255, 255, 255, 84, 83]
		+ [24, 16, 8, 0].map { UInt8(truncatingIfNeeded: count >> $0) }
}
