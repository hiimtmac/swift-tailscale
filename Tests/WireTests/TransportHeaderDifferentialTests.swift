// Copyright (c) Tailscale Inc & AUTHORS
// SPDX-License-Identifier: BSD-3-Clause

import Testing
import Wire

@Suite("UDP and TCP Rust differential fixtures")
struct TransportHeaderDifferentialTests {
	@Test("etherparse 0.19.0: UDP parsing and every field, aligned and unaligned")
	func udpReference() throws {
		try compare(udpReferenceCases, count: 2304, tcp: false)
	}

	@Test("etherparse 0.19.0: TCP parsing and every field/option, aligned and unaligned")
	func tcpReference() throws {
		try compare(tcpReferenceCases, count: 3072, tcp: true)
	}

	private func compare(
		_ corpus: String,
		count: Int,
		tcp: Bool
	) throws {
		let cases = corpus.split(separator: "\n")
		#expect(cases.count == count)
		for (index, line) in cases.enumerated() {
			let parts = line.split(separator: "|", omittingEmptySubsequences: false)
			try #require(parts.count == 2)
			let bytes = try parts[0].split(separator: ",").map { try #require(UInt8($0)) }
			let expected = try parts[1].split(separator: ",").map { try #require(Int($0)) }
			let actual = tcp ? tcpFields(bytes.span) : udpFields(bytes.span)
			#expect(actual == expected, "Rust case \(index)")
			let padded = [UInt8(0xff)] + bytes + [0xfe]
			let input = padded.span.extracting(1..<(padded.count - 1))
			let unaligned = tcp ? tcpFields(input) : udpFields(input)
			#expect(unaligned == expected, "Unaligned Rust case \(index)")
		}
	}

	private func udpFields(_ bytes: Span<UInt8>) -> [Int] {
		do {
			let view = try UDPHeaderView(bytes)
			return [
				0, view.headerLength, Int(view.sourcePort), Int(view.destinationPort),
				Int(view.length), Int(view.checksum),
			]
		} catch {
			switch error {
			case .truncated(let required, let actual): return [1, required, actual]
			}
		}
	}

	private func tcpFields(_ bytes: Span<UInt8>) -> [Int] {
		do {
			let view = try TCPHeaderView(bytes)
			var result = [
				0, view.headerLength, Int(view.sourcePort), Int(view.destinationPort),
				Int(view.sequenceNumber), Int(view.acknowledgmentNumber), Int(view.dataOffset),
			]
			for flag in [
				view.ns, view.fin, view.syn, view.rst, view.psh, view.ack, view.urg, view.ece, view.cwr,
			] {
				result.append(flag ? 1 : 0)
			}
			result += [Int(view.windowSize), Int(view.checksum), Int(view.urgentPointer)]
			let options = view.options
			for i in options.indices { result.append(Int(options[i])) }
			return result
		} catch {
			switch error {
			case .truncated(let required, let actual): return [1, required, actual]
			case .dataOffsetTooSmall(let offset): return [2, Int(offset)]
			}
		}
	}
}
