// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Testing
import Wire

@Suite("IPv6 Rust differential fixtures")
struct IPv6HeaderDifferentialTests {
	@Test("etherparse 0.19.0: checked parsing and every field, aligned and unaligned")
	func referenceCases() throws {
		let cases = ipv6ReferenceCases.split(separator: "\n")
		#expect(cases.count == 2560)
		for (index, line) in cases.enumerated() {
			let parts = line.split(separator: "|", omittingEmptySubsequences: false)
			try #require(parts.count == 2)
			let bytes = try parts[0].split(separator: ",").map { try #require(UInt8($0)) }
			let expected = try parts[1].split(separator: ",").map { try #require(Int($0)) }
			let actual = readFields(bytes.span)
			#expect(actual == expected, "Rust case \(index)")
			let padded = [UInt8(0xff)] + bytes + [0xfe]
			let unaligned = readFields(padded.span.extracting(1..<(padded.count - 1)))
			#expect(unaligned == expected, "Unaligned Rust case \(index)")
		}
	}

	private func readFields(_ bytes: Span<UInt8>) -> [Int] {
		do {
			let view = try IPv6HeaderView(bytes)
			var result = [
				0, view.headerLength, Int(view.version), Int(view.trafficClass), Int(view.dscp),
				Int(view.ecn),
				Int(view.flowLabel), Int(view.payloadLength), Int(view.nextHeader), Int(view.hopLimit),
			]
			let source = view.source
			let destination = view.destination
			for i in 0..<16 { result.append(Int(source[i])) }
			for i in 0..<16 { result.append(Int(destination[i])) }
			return result
		} catch {
			switch error {
			case .truncated(let required, let actual): return [1, required, actual]
			case .unexpectedVersion(let value): return [2, Int(value)]
			}
		}
	}
}
