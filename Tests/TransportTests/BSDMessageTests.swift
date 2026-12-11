// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

// Ported from ts_netmon/tests/macos.rs at b44db0da2dc2.
import Testing
@testable import TransportNative

@testable import Transport

@Suite("ts_netmon::macos")
struct BSDMessageTests {
	@Test("chunks", arguments: BSDDumpFixtures.samples)
	func chunks(sample: BSDDumpFixtures.Sample) throws {
		let bytes = sample.bytes
		var offset = 0
		var count = 0
		while offset < bytes.count {
			let length = try BSDMessage.chunkLength(bytes.span.extracting(offset...))
			offset += length
			count += 1
		}
		#expect(offset == bytes.count)
		#expect(count == sample.count)
	}

	@Test("parse_internal", arguments: BSDDumpFixtures.samples)
	func parseInternal(sample: BSDDumpFixtures.Sample) throws {
		let bytes = sample.bytes
		var offset = 0
		while offset < bytes.count {
			let chunk = try BSDMessage.chunkLength(bytes.span.extracting(offset...))
			let input = bytes.span.extracting(offset..<(offset + chunk))
			let header = try BSDMessageHeader(input)
			let addresses = try BSDAddress.parseAll(input.extracting(header.length...))
			#expect(addresses.allSatisfy { $0 != nil })
			offset += chunk
		}
		#expect(offset == bytes.count)
	}

	@Test("parse_full", arguments: BSDDumpFixtures.samples)
	func parseFull(sample: BSDDumpFixtures.Sample) throws {
		let bytes = sample.bytes
		let messages = try BSDMessage.parseDump(bytes.span)
		#expect(messages.count == sample.count)
	}

	@Test("Truncated dumps never produce a partial replacement snapshot")
	func truncated() {
		for sample in BSDDumpFixtures.samples {
			let bytes = sample.bytes
			#expect(throws: NetworkMonitorError.malformedMessage) {
				try BSDMessage.parseDump(bytes.span.extracting(..<(bytes.count - 1)))
			}
		}
		let malformed: [[UInt8]] = [[0, 0], [1, 0], [4, 0, 5, 4], [4, 0, 5, 255]]
		for bytes in malformed {
			#expect(throws: NetworkMonitorError.malformedMessage) {
				try BSDMessage.parseDump(bytes.span)
			}
		}
	}
}
