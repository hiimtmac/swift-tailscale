// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Testing
import Wire

@Suite("IPv4 Rust differential fixtures")
struct IPv4HeaderDifferentialTests {
	@Test("etherparse 0.19.0: checked parsing and every field, aligned and unaligned")
	func referenceCases() throws {
		let cases = ipv4ReferenceCases.split(separator: "\n")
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
			let view = try IPv4HeaderView(bytes)
			var result = [
				0, view.headerLength, Int(view.version), Int(view.ihl), Int(view.dscp), Int(view.ecn),
				Int(view.totalLength), Int(view.identification), view.dontFragment ? 1 : 0,
				view.moreFragments ? 1 : 0, Int(view.fragmentOffset), Int(view.timeToLive),
				Int(view.protocolNumber), Int(view.headerChecksum), view.isFragmentingPayload ? 1 : 0,
				(try? view.payloadLength()) ?? -1,
			]
			let source = view.source
			let destination = view.destination
			for i in 0..<4 { result.append(Int(source[i])) }
			for i in 0..<4 { result.append(Int(destination[i])) }
			for i in view.options.indices { result.append(Int(view.options[i])) }
			return result
		} catch {
			switch error {
			case .truncated(let required, let actual): return [1, required, actual]
			case .unexpectedVersion(let value): return [2, Int(value)]
			case .invalidHeaderLength(let value): return [3, Int(value)]
			case .totalLengthTooSmall(let required, let actual): return [4, required, actual]
			}
		}
	}
}
